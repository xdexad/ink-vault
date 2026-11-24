/* Hardware crypto wrappers (RNG, HASH, AES, SAES with DHUK) with byte-array
 * interfaces. All functions are blocking (microseconds to a few ms) and use
 * the CubeMX2-generated handles. See firmware/VAULT_DESIGN.md §6. */
#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CRYPTO_SHA256_LEN   32u
#define CRYPTO_SHA1_LEN     20u
#define CRYPTO_SHA512_LEN   64u
#define CRYPTO_GCM_NONCE    12u
#define CRYPTO_GCM_TAG      16u
#define CRYPTO_KEY256       32u

/* True random bytes from the TRNG (NIST configuration); seed errors are
 * recovered and retried (up to 4 attempts per 16 bytes). */
bool crypto_random(void *buf, size_t len);

typedef struct {
  uint32_t errors;       /* failed HAL calls */
  uint32_t recoveries;   /* successful seed-error recoveries */
  uint32_t failures;     /* crypto_random() calls that gave up */
  uint32_t last_status;  /* HAL status of the last error */
  uint32_t last_sr;      /* RNG_SR at the last error */
} crypto_rng_stats_t;
void crypto_rng_get_stats(crypto_rng_stats_t *st);

bool crypto_sha256(const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN]);
bool crypto_hmac_sha1(const void *key, size_t key_len, const void *data, size_t len,
                      uint8_t out[CRYPTO_SHA1_LEN]);
bool crypto_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len,
                        uint8_t out[CRYPTO_SHA256_LEN]);
bool crypto_hmac_sha512(const void *key, size_t key_len, const void *data, size_t len,
                        uint8_t out[CRYPTO_SHA512_LEN]);

/* AES-256-GCM, 96-bit nonce, 128-bit tag. in/out may be the same buffer.
 * aad <= 64 bytes, data <= 4096 bytes, any length (not only multiples of 4). */
bool crypto_gcm_encrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        uint8_t tag[CRYPTO_GCM_TAG]);
/* Returns false (and wipes out) if the tag does not match. */
bool crypto_gcm_decrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        const uint8_t tag[CRYPTO_GCM_TAG]);

/* AES-256-ECB encryption of 16-byte blocks with the device-unique hardware
 * key (SAES, DHUK). Deterministic per chip, impossible to compute elsewhere. */
bool crypto_dhuk_ecb(const void *in, void *out, size_t len);

/* Diagnostics of the last AES-GCM failure: (step << 8) | HAL status. */
uint32_t crypto_last_error(void);

/* Constant-time compare; wipe that the compiler does not remove. */
bool crypto_equal(const void *a, const void *b, size_t len);
void crypto_wipe(void *p, size_t len);

/* Known-answer tests of every primitive; prints a report via console if
 * verbose. Returns true if all pass. */
bool crypto_selftest(bool verbose);

#endif /* CRYPTO_H */
