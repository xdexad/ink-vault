/* See base32.h. */
#include "base32.h"

static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

size_t base32_decode(const char *in, uint8_t *out, size_t max)
{
  uint32_t acc = 0;
  unsigned bits = 0;
  size_t n = 0;
  for (; *in; in++) {
    char c = *in;
    if (c == ' ' || c == '-' || c == '=') continue;
    if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= '2' && c <= '7') v = c - '2' + 26;
    else return BASE32_ERROR;
    acc = (acc << 5) | (uint32_t)v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if (n >= max) return BASE32_ERROR;
      out[n++] = (uint8_t)(acc >> bits);
    }
  }
  return n;
}

size_t base32_encode(const uint8_t *in, size_t len, char *out, size_t max)
{
  uint32_t acc = 0;
  unsigned bits = 0;
  size_t n = 0;
  for (size_t i = 0; i < len; i++) {
    acc = (acc << 8) | in[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      if (n + 1u >= max) return BASE32_ERROR;
      out[n++] = alphabet[(acc >> bits) & 31u];
    }
  }
  if (bits > 0u) {
    if (n + 1u >= max) return BASE32_ERROR;
    out[n++] = alphabet[(acc << (5u - bits)) & 31u];
  }
  out[n] = '\0';
  return n;
}
