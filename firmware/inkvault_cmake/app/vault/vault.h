/* Vault key management: creation, PIN unlock with a persistent attempt
 * counter, lock, wipe.
 *
 *   K_pin = SAES-ECB[DHUK]( SHA-256(salt || PIN || "InkVault PIN v1") )
 *   state = AES-256-GCM(K_pin, VK), AAD = "IVS1" || version || salt
 *
 * The PIN is 6 hex symbols (0-9, A-F; case-insensitive on input). After
 * VAULT_MAX_ATTEMPTS consecutive wrong PINs the whole bank 2 is erased. An optional duress PIN erases it at
 * once and opens an empty vault (vault_set_duress).
 * The failure counter is written to flash BEFORE a PIN is checked. */
#ifndef VAULT_H
#define VAULT_H

#include <stdbool.h>
#include <stdint.h>

#define VAULT_PIN_LEN       6u
#define VAULT_MAX_ATTEMPTS  3u
#define VAULT_KEY_LEN       32u

typedef enum {
  VAULT_NONE = 0,     /* no vault on the device */
  VAULT_LOCKED,
  VAULT_UNLOCKED,
} vault_state_t;

typedef enum {
  VAULT_OK = 0,
  VAULT_ERR_PIN_FORMAT,   /* not 6 hex symbols */
  VAULT_ERR_BAD_PIN,      /* wrong PIN, attempts remain */
  VAULT_ERR_WIPED,        /* wrong PIN, last attempt: vault erased */
  VAULT_ERR_STATE,        /* operation not allowed in this state */
  VAULT_ERR_FLASH,
  VAULT_ERR_CRYPTO,       /* RNG/SAES/AES failure or self-test failed */
  VAULT_ERR_HOLD,         /* weaker settings without the owner's B4 hold (kconfirm.h) */
  VAULT_ERR_SAME_PIN,     /* the PIN and the duress PIN would be the same */
} vault_result_t;

/* Scan the state pages; call once at boot (after the crypto self-test). */
void vault_init(bool crypto_ok);
vault_state_t vault_state(void);
uint8_t vault_attempts_left(void);
uint32_t vault_state_seq(void);

/* Create a new vault (only when there is none). Erases bank 2 first. */
vault_result_t vault_create(const char *pin);
vault_result_t vault_unlock(const char *pin);
void vault_lock(void);
/* Erase bank 2 completely and forget the key. */
vault_result_t vault_wipe(void);
/* Re-wrap the vault key under a new PIN (vault must be unlocked). */
vault_result_t vault_change_pin(const char *new_pin);
/* Duress PIN (a second PIN for coercion): entered at an unlock instead of the PIN, it erases the whole vault
 * and opens a new, empty vault with that PIN and the same settings, which then looks like a device that was
 * reset and set up again. It counts as no wrong attempt. Set / replace (unlocked; it must differ from the PIN),
 * remove, and whether one is set (no PIN is ever readable). vault_change_pin() refuses the duress PIN. */
vault_result_t vault_set_duress(const char *pin);
vault_result_t vault_clear_duress(void);
bool vault_duress_on(void);
/* Vault key while unlocked, else NULL. Kernel memory: unprivileged code may only test
 * it against NULL (kernel.h). */
const uint8_t *vault_key(void);
/* Key identifier for tests: the first 4 bytes of SHA-256(key || "id"), not the key.
 * False while locked. */
bool vault_key_id(uint8_t id[4]);

/* Settings word kept in the state record (settings.h); 0 = none / no vault. */
uint32_t vault_settings(void);
/* Store a new settings word (vault locked or unlocked; one state record). */
vault_result_t vault_save_settings(uint32_t settings);
/* Second (low byte, settings_pack_ext) and third (high byte, settings_pack_ext2) settings bytes, 0 = defaults;
 * saved together with the settings word in one state record. */
uint16_t vault_settings_ext(void);
vault_result_t vault_save_settings2(uint32_t settings, uint16_t ext);

const char *vault_result_name(vault_result_t r);
const char *vault_state_name(vault_state_t s);

#endif /* VAULT_H */
