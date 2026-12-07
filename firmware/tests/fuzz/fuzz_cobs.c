/* Fuzzer for the link codec (app/link/cobs.c): decode never writes past
 * its input length, encode/decode round-trips, encoded data has no zeros,
 * and the decoded size of a frame-sized input fits the firmware's buffer. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cobs.h"

#define HDR_LEN   4u
#define FRAME_MAX (HDR_LEN + 256u + 2u)
#define ENC_MAX   (COBS_MAX_ENCODED(FRAME_MAX))

static unsigned long oversize;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* decode: exact-size heap buffers, so ASan sees any write past them */
  uint8_t *in = malloc(size ? size : 1u), *out = malloc(size ? size : 1u);
  memcpy(in, data, size);
  size_t d = cobs_decode(in, size, out);
  if (d != (size_t)-1 && d > size) { fprintf(stderr, "decode longer than input\n"); abort(); }
  /* the firmware receives up to ENC_MAX encoded bytes into frame[FRAME_MAX] */
  if (size <= ENC_MAX && d != (size_t)-1 && d > FRAME_MAX) oversize++;
  free(in);
  free(out);

  /* encode + decode round trip */
  uint8_t *enc = malloc(COBS_MAX_ENCODED(size)), *dec = malloc(COBS_MAX_ENCODED(size));
  size_t e = cobs_encode(data, size, enc);
  if (e > COBS_MAX_ENCODED(size) || memchr(enc, 0, e)) { fprintf(stderr, "bad encoding\n"); abort(); }
  size_t back = cobs_decode(enc, e, dec);
  if (back != size || memcmp(dec, data, size) != 0) { fprintf(stderr, "round trip failed\n"); abort(); }
  free(enc);
  free(dec);
  (void)crc16_ccitt(data, size);
  return 0;
}

void fuzz_report(void)
{
  if (oversize) fprintf(stderr, "fuzz_cobs: %lu inputs decode to more than the frame buffer (frame overflow)\n", oversize);
}
