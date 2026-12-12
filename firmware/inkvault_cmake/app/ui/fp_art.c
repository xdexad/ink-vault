/* Device fingerprint code and picture: see fp_art.h. */
#include "fp_art.h"

static uint64_t fp_bits(const uint8_t fp[FP_ART_LEN])
{
  uint64_t v = 0;
  for (unsigned i = 0; i < FP_ART_LEN; i++) v = (v << 8) | fp[i];
  return v;
}

void fp_code(const uint8_t fp[FP_ART_LEN], char out[FP_CODE_SIZE])
{
  static const char alphabet[33] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  uint64_t v = fp_bits(fp);
  unsigned o = 0;
  for (int i = 0; i < 8; i++) {
    if (i == 4) out[o++] = '-';
    out[o++] = alphabet[(v >> (35 - 5 * i)) & 31u];
  }
  out[o] = '\0';
}

static unsigned bit_count(uint32_t x)
{
  unsigned n = 0;
  for (; x != 0u; x &= x - 1u) n++;
  return n;
}

uint32_t fp_pattern(const uint8_t fp[FP_ART_LEN])
{
  uint64_t v = fp_bits(fp);
  uint32_t free15 = (uint32_t)((v ^ (v >> 15) ^ (v >> 30)) & 0x7FFFu);
  unsigned n = bit_count(free15);
  if (n < 4u || n > 11u) free15 ^= 0x2AAAu;      /* lands in 4..11 for every n outside */
  uint32_t p = 0;
  for (int row = 0; row < FP_GRID; row++) {
    for (int col = 0; col < 3; col++) {
      if ((free15 >> (row * 3 + col)) & 1u) {
        p |= 1u << (row * FP_GRID + col);
        p |= 1u << (row * FP_GRID + (FP_GRID - 1 - col));
      }
    }
  }
  return p;
}
