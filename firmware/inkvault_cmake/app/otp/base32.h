/* Base32 (RFC 4648) decoding of TOTP secrets as given by services
 * ("JBSWY3DPEHPK3PXP"): case-insensitive, spaces, dashes and '=' padding
 * ignored. Pure C, host-tested. */
#ifndef BASE32_H
#define BASE32_H

#include <stddef.h>
#include <stdint.h>

#define BASE32_ERROR ((size_t)-1)

/* Returns the number of bytes written, or BASE32_ERROR on an invalid
 * character or if max is too small. */
size_t base32_decode(const char *in, uint8_t *out, size_t max);
/* Encodes without padding; out needs ceil(len*8/5)+1 bytes. */
size_t base32_encode(const uint8_t *in, size_t len, char *out, size_t max);

#endif /* BASE32_H */
