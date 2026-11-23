/* See crc32.h. Bitwise, no table (small; speed is not critical). */
#include "crc32.h"

uint32_t crc32_update(uint32_t crc, const void *data, size_t len)
{
  const uint8_t *p = data;
  uint32_t c = ~crc;
  while (len--) {
    c ^= *p++;
    for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
  }
  return ~c;
}
