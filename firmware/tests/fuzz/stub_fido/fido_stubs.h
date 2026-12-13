/* Stubs of the kernel modules fido_auth.c uses (fuzz_fido.c implements them): an in-memory entry store,
 * fake crypto (no PKA, no DHUK) and checks that nothing is signed or stored without the owner. */
#ifndef FIDO_STUBS_H
#define FIDO_STUBS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CRYPTO_SHA256_LEN 32u
#define CRYPTO_KEY256     32u
#define ECC_P256_LEN      32u
#define ECC_P256_PUB      65u
#define VAULT_KEY_LEN     32u
bool crypto_random(void *buf, size_t len);
bool crypto_sha256(const void *data, size_t len, uint8_t out[32]);
bool crypto_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len, uint8_t out[32]);
bool crypto_dhuk_ecb(const void *in, void *out, size_t len);
void crypto_wipe(void *p, size_t n);
bool crypto_equal(const void *a, const void *b, size_t n);
bool ecc_p256_priv_ok(const uint8_t d[32]);
bool ecc_p256_pub_from(const uint8_t d[32], uint8_t pub[65]);
bool ecc_p256_sign(const uint8_t d[32], const uint8_t *pub, const uint8_t h[32], uint8_t r[32], uint8_t s[32]);

typedef enum { VAULT_NONE = 0, VAULT_LOCKED, VAULT_UNLOCKED } vault_state_t;
vault_state_t vault_state(void);
const uint8_t *vault_key(void);

typedef enum { VLOG_OK = 0, VLOG_ERR_LOCKED, VLOG_ERR_NOT_FOUND, VLOG_ERR_FULL, VLOG_ERR_TOO_BIG, VLOG_ERR_FLASH,
               VLOG_ERR_CRYPTO, VLOG_ERR_IDS } vlog_result_t;
bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len);
uint16_t vlog_next(uint16_t after);

typedef enum { ENTRY_PASSWORD = 1, ENTRY_PASSKEY = 7 } entry_type_t;
typedef enum { FIELD_TITLE = 1, FIELD_USER = 2, FIELD_FIDO_RP = 48, FIELD_FIDO_UID = 49, FIELD_FIDO_CRED = 50 } entry_field_t;
typedef struct { uint8_t tag; uint16_t len; const void *data; } entry_field_desc_t;
vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len);
vlog_result_t entry_write(uint16_t *id, entry_type_t type, const entry_field_desc_t *fields, uint32_t count);

typedef enum { KC_OP_NONE = 0, KC_OP_FIDO = 10 } kc_op_t;
bool kconfirm_take(kc_op_t op, uint32_t arg);
bool kernel_serving(const void *fn);
uint32_t HAL_GetTick(void);
#endif
