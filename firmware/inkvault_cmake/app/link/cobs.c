/* See cobs.h. */
#include "cobs.h"

size_t cobs_encode(const uint8_t *in, size_t len, uint8_t *out)
{
  size_t code_pos = 0, o = 1;
  uint8_t code = 1;
  for (size_t i = 0; i < len; i++) {
    if (in[i] == 0u) {
      out[code_pos] = code;
      code_pos = o++;
      code = 1;
    } else {
      out[o++] = in[i];
      if (++code == 0xFFu) {
        out[code_pos] = code;
        code_pos = o++;
        code = 1;
      }
    }
  }
  out[code_pos] = code;
  return o;
}

size_t cobs_decode_max(const uint8_t *in, size_t len, uint8_t *out, size_t max)
{
  size_t i = 0, o = 0;
  while (i < len) {
    uint8_t code = in[i++];
    if (code == 0u) {
      return (size_t)-1;
    }
    for (uint8_t k = 1; k < code; k++) {
      if (i >= len || in[i] == 0u || o >= max) {
        return (size_t)-1;
      }
      out[o++] = in[i++];
    }
    if (code != 0xFFu && i < len) {
      if (o >= max) {
        return (size_t)-1;
      }
      out[o++] = 0;
    }
  }
  return o;
}

size_t cobs_decode(const uint8_t *in, size_t len, uint8_t *out)
{
  return cobs_decode_max(in, len, out, (size_t)-1);
}

uint16_t crc16_ccitt(const uint8_t *data, size_t len)
{
  uint16_t crc = 0xFFFFu;
  for (size_t i = 0; i < len; i++) {
    crc ^= (uint16_t)data[i] << 8;
    for (int b = 0; b < 8; b++) {
      crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
    }
  }
  return crc;
}
