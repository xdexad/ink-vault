/* Host tests for the companion link framing (COBS, CRC-16). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cobs.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static void roundtrip(const uint8_t *in, size_t n)
{
  uint8_t enc[COBS_MAX_ENCODED(1000)], dec[1000];
  size_t e = cobs_encode(in, n, enc);
  CHECK(e <= COBS_MAX_ENCODED(n), "encoded too long (%zu > %zu)", e, (size_t)COBS_MAX_ENCODED(n));
  CHECK(memchr(enc, 0, e) == NULL, "zero byte in encoded data (n=%zu)", n);
  size_t d = cobs_decode(enc, e, dec);
  CHECK(d == n && memcmp(dec, in, n) == 0, "roundtrip failed for n=%zu (got %zu)", n, d);
}

int main(void)
{
  CHECK(crc16_ccitt((const uint8_t *)"123456789", 9) == 0x29B1u, "CRC check value");

  const uint8_t v1[] = { 0x00 }, e1[] = { 0x01, 0x01 };
  const uint8_t v2[] = { 0x11, 0x22, 0x00, 0x33 }, e2[] = { 0x03, 0x11, 0x22, 0x02, 0x33 };
  uint8_t out[16];
  CHECK(cobs_encode(v1, 1, out) == 2 && memcmp(out, e1, 2) == 0, "COBS vector 1");
  CHECK(cobs_encode(v2, 4, out) == 5 && memcmp(out, e2, 5) == 0, "COBS vector 2");

  uint8_t buf[1000];
  roundtrip(buf, 0);
  for (size_t n = 1; n < 1000; n += 7) {
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)(rand() & ((n & 1) ? 0xFF : 0x03));
    roundtrip(buf, n);
  }
  memset(buf, 0x55, sizeof(buf));        /* long runs without zeros: 254/255 boundaries */
  for (size_t n = 250; n < 520; n++) roundtrip(buf, n);

  const uint8_t bad[] = { 0x05, 0x11, 0x22 };   /* code says 4 data bytes, only 2 */
  CHECK(cobs_decode(bad, sizeof(bad), out) == (size_t)-1, "malformed input accepted");

  {
    /* frame overflow: 262 x code 1 + code 2 + data decodes to 263 bytes: must not fit 262 */
    static uint8_t enc[265], dec[263];
    memset(enc, 1, 262);
    enc[262] = 2;
    enc[263] = 0x41;
    CHECK(cobs_decode_max(enc, 264, dec, 262) == (size_t)-1, "decode limit exceeded");
    CHECK(cobs_decode_max(enc, 264, dec, 263) == 263 && dec[262] == 0x41, "decode within limit");
  }
  printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
  return fails ? 1 : 0;
}
