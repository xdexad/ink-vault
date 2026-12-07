/* NIST P-256 on the PKA (link pairing): ephemeral key pair, public-key check,
 * ECDH. Keys are big endian; a public key is 65 bytes 0x04 || X || Y.
 * The private scalar stays in the caller's buffer and is wiped by the caller;
 * the PKA RAM is mass-erased after every operation that used it. */
#ifndef ECC_P256_H
#define ECC_P256_H

#include <stdbool.h>
#include <stdint.h>

#define ECC_P256_LEN  32u
#define ECC_P256_PUB  65u

/* Random private key d in [1, n-1] and its public key. */
bool ecc_p256_keygen(uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB]);
/* 0x04 prefix, coordinates < p, point on the curve. */
bool ecc_p256_pub_ok(const uint8_t pub[ECC_P256_PUB]);
/* Shared secret = X of d * peer (peer checked first). */
bool ecc_p256_ecdh(const uint8_t d[ECC_P256_LEN], const uint8_t peer[ECC_P256_PUB], uint8_t secret[ECC_P256_LEN]);
/* Known-answer and consistency test (d = 1 gives G; d1*(d2 G) = d2*(d1 G)). */
bool ecc_p256_selftest(void);

#endif /* ECC_P256_H */
