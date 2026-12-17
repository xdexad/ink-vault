/* NIST P-384 on the PKA (smart-card slots with alg 14): key pair, public-key check, ECDH, ECDSA. Keys are big
 * endian; a public key is 97 bytes 0x04 || X || Y. The private scalar stays in the caller's buffer and is wiped
 * by the caller; the PKA RAM is mass-erased after every operation that used it. */
#ifndef ECC_P384_H
#define ECC_P384_H

#include <stdbool.h>
#include <stdint.h>

#define ECC_P384_LEN  48u
#define ECC_P384_PUB  97u

/* Random private key d in [1, n-1] and its public key. */
bool ecc_p384_keygen(uint8_t d[ECC_P384_LEN], uint8_t pub[ECC_P384_PUB]);
/* Uncompressed point on the curve (coordinates below p). */
bool ecc_p384_pub_ok(const uint8_t pub[ECC_P384_PUB]);
/* X coordinate of d * peer; false for a point off the curve. */
bool ecc_p384_ecdh(const uint8_t d[ECC_P384_LEN], const uint8_t peer[ECC_P384_PUB], uint8_t secret[ECC_P384_LEN]);
/* ECDSA with a 48-byte hash value (a shorter digest is passed left-padded with zeros). pub != NULL: the
 * signature is verified before it is returned (fault check). */
bool ecc_p384_sign(const uint8_t d[ECC_P384_LEN], const uint8_t *pub, const uint8_t h[ECC_P384_LEN],
                   uint8_t r[ECC_P384_LEN], uint8_t s[ECC_P384_LEN]);
bool ecc_p384_verify(const uint8_t pub[ECC_P384_PUB], const uint8_t h[ECC_P384_LEN], const uint8_t r[ECC_P384_LEN],
                     const uint8_t s[ECC_P384_LEN]);
/* 1 * G = G, G on the curve, a changed G not, ECDH of two fresh keys agrees. */
bool ecc_p384_selftest(void);

#endif /* ECC_P384_H */
