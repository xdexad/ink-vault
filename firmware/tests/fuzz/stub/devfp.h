/* Fuzz stub of crypto/devfp.h: a fixed fingerprint (no SAES, no DHUK). */
#ifndef DEVFP_H
#define DEVFP_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define DEVFP_LEN 5u

static inline bool devfp_get(uint8_t out[DEVFP_LEN])
{
  static const uint8_t fp[DEVFP_LEN] = { 0x12, 0x34, 0x56, 0x78, 0x9A };
  memcpy(out, fp, DEVFP_LEN);
  return true;
}

#endif /* DEVFP_H */
