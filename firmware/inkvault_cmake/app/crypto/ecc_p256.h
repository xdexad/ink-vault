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
/* d in [1, n-1]. */
bool ecc_p256_priv_ok(const uint8_t d[ECC_P256_LEN]);
/* pub = d * G (d checked first). */
bool ecc_p256_pub_from(const uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB]);
/* ECDSA signature (r, s) of the 32-byte hash h with a random nonce (protected PKA mode). With pub, the
 * signature is verified before it is returned (fault check); NULL skips that. */
bool ecc_p256_sign(const uint8_t d[ECC_P256_LEN], const uint8_t *pub, const uint8_t h[32], uint8_t r[32], uint8_t s[32]);
/* ECDSA verification on the PKA. */
bool ecc_p256_verify(const uint8_t pub[ECC_P256_PUB], const uint8_t h[32], const uint8_t r[32], const uint8_t s[32]);
/* Known-answer and consistency test (d = 1 gives G; d1*(d2 G) = d2*(d1 G)). */
bool ecc_p256_selftest(void);

#endif /* ECC_P256_H */
