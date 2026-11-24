/* Host tests for Base32 (RFC 4648 §10 vectors). */
#include <stdio.h>
#include <string.h>

#include "base32.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

int main(void)
{
  static const char *plain[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
  static const char *enc[] = { "", "MY", "MZXQ", "MZXW6", "MZXW6YQ", "MZXW6YTB", "MZXW6YTBOI" };
  static const char *padded[] = { "", "MY======", "MZXQ====", "MZXW6===", "MZXW6YQ=", "MZXW6YTB",
                                  "MZXW6YTBOI======" };
  char out[32];
  uint8_t dec[32];
  for (int i = 0; i < 7; i++) {
    size_t n = base32_encode((const uint8_t *)plain[i], strlen(plain[i]), out, sizeof(out));
    CHECK(n == strlen(enc[i]) && strcmp(out, enc[i]) == 0, "encode %s -> %s", plain[i], out);
    n = base32_decode(padded[i], dec, sizeof(dec));
    CHECK(n == strlen(plain[i]) && memcmp(dec, plain[i], n) == 0, "decode %s", padded[i]);
  }
  size_t n = base32_decode("mzxw 6ytb-oi", dec, sizeof(dec));
  CHECK(n == 6 && memcmp(dec, "foobar", 6) == 0, "lowercase/spaces/dashes");
  CHECK(base32_decode("MZ1W", dec, sizeof(dec)) == BASE32_ERROR, "invalid char accepted");
  CHECK(base32_decode("MZXW6YTBOI", dec, 3) == BASE32_ERROR, "overflow accepted");
  /* Typical authenticator secret: "JBSWY3DPEHPK3PXP" = "Hello!\xDE\xAD\xBE\xEF" */
  n = base32_decode("JBSWY3DPEHPK3PXP", dec, sizeof(dec));
  CHECK(n == 10 && memcmp(dec, "Hello!\xDE\xAD\xBE\xEF", 10) == 0, "JBSWY3DPEHPK3PXP");
  printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
  return fails ? 1 : 0;
}
