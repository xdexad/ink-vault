/* Device fingerprint: a short public value that only this chip can produce.
 *
 * The kernel encrypts a fixed block with the device-unique hardware key (SAES,
 * DHUK), hashes the result with a label and keeps the first DEVFP_LEN bytes.
 * The DHUK output itself never leaves this module; the short value is public
 * (shown on the lock and about screens, printed by the console `fp`). It does
 * not depend on the vault and does not change any vault key. */
#ifndef DEVFP_H
#define DEVFP_H

#include <stdbool.h>
#include <stdint.h>

#define DEVFP_LEN 5u   /* 40 bits: eight base32 characters */

/* Copies the fingerprint into out; computed on the first call, then cached.
 * False if the SAES or HASH engine failed (out is left untouched). */
bool devfp_get(uint8_t out[DEVFP_LEN]);

#endif /* DEVFP_H */
