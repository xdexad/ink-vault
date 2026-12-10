/* Host stand-ins for the firmware headers that link.c and link_fill.c include
 * (hardware, vault, UI, USB). Every stub header in this directory includes this
 * file; the fake implementations are in fuzz_stubs.c. Fuzzing only. */
#ifndef FUZZ_STUBS_H
#define FUZZ_STUBS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* main.h, version.h, boot_dfu.h */
uint32_t HAL_GetTick(void);
extern uint32_t fuzz_uid[3];
#define UID_BASE ((uintptr_t)fuzz_uid)
#define FW_VERSION_MAJOR 0
#define FW_VERSION_MINOR 0
#define FW_VERSION_PATCH 0
#ifndef INKVAULT_DFU_ENTRY
#define INKVAULT_DFU_ENTRY 1
#endif
bool boot_dfu_possible(void);
void boot_enter_dfu(void);
void power_note_activity(void);

/* crypto.h (fake, deterministic, checkable: stub/fake_crypto.c — NOT cryptography) */
#define CRYPTO_SHA256_LEN   32u
#define CRYPTO_GCM_NONCE    12u
#define CRYPTO_GCM_TAG      16u
#define CRYPTO_KEY256       32u
void crypto_wipe(void *p, size_t len);
bool crypto_equal(const void *a, const void *b, size_t len);
bool crypto_random(void *buf, size_t len);

/* pwgen.h (change password) */
typedef enum { PWGEN_CHARS = 0, PWGEN_WORDS = 1 } pwgen_mode_t;
typedef struct { uint8_t mode, length, classes; bool no_ambiguous; uint8_t words; } pwgen_opts_t;
typedef bool (*pwgen_rng_fn)(void *buf, size_t len);
void pwgen_defaults(pwgen_opts_t *o);
bool pwgen_generate(const pwgen_opts_t *o, pwgen_rng_fn rng, char *out, size_t max, size_t *len);
bool crypto_sha256(const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN]);
bool crypto_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN]);
bool crypto_gcm_encrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        uint8_t tag[CRYPTO_GCM_TAG]);
bool crypto_gcm_decrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        const uint8_t tag[CRYPTO_GCM_TAG]);

/* ecc_p256.h (fake: pub = 04 || F(d); ECDH = F(sorted public keys), so both sides agree) */
#define ECC_P256_LEN  32u
#define ECC_P256_PUB  65u
bool ecc_p256_keygen(uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB]);
bool ecc_p256_pub_ok(const uint8_t pub[ECC_P256_PUB]);
bool ecc_p256_ecdh(const uint8_t d[ECC_P256_LEN], const uint8_t peer[ECC_P256_PUB], uint8_t secret[ECC_P256_LEN]);
void fake_pub_of(const uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB]);

/* vault.h, vlog.h, entries.h */
typedef enum { VAULT_NONE = 0, VAULT_LOCKED, VAULT_UNLOCKED } vault_state_t;
vault_state_t vault_state(void);
const uint8_t *vault_key(void);
typedef enum { VLOG_OK = 0, VLOG_ERR_LOCKED, VLOG_ERR_NOT_FOUND } vlog_result_t;
bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len);
uint16_t vlog_next(uint16_t after);
typedef enum { ENTRY_PASSWORD = 1, ENTRY_TOTP = 2, ENTRY_NOTE = 3, ENTRY_KEY = 4, ENTRY_IDENTITY = 5 } entry_type_t;
#define FUZZ_ENTRY_CARD 6u
#define FUZZ_CMD_LOCK 0x06u   /* LINK_CMD_LOCK (link.h) */   /* ENTRY_CARD (link_fill.c uses the number) */
typedef enum {
  FIELD_TITLE = 1, FIELD_USER = 2, FIELD_PASSWORD = 3, FIELD_URL = 4, FIELD_NOTES = 5,
  FIELD_PW_NEW = 11, FIELD_PW_OLD = 12,
  FIELD_ID_GIVEN = 32, FIELD_ID_FAMILY, FIELD_ID_FULL, FIELD_ID_STREET, FIELD_ID_CITY, FIELD_ID_POSTAL,
  FIELD_ID_COUNTRY, FIELD_ID_PHONE, FIELD_ID_EMAIL, FIELD_ID_BIRTH, FIELD_ID_NUMBER, FIELD_ID_PROFILE,
} entry_field_t;
vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len);
typedef struct { uint8_t tag; uint16_t len; const void *data; } entry_field_desc_t;
vlog_result_t entry_update(uint16_t *id, uint8_t type, const entry_field_desc_t *fields, uint32_t count);
typedef struct { uint8_t tag; void *out; uint16_t max; uint16_t len; bool cut; } entry_want_t;
vlog_result_t entry_fields(uint16_t id, entry_want_t *want, uint32_t count);
vlog_result_t entry_summary(uint16_t id, uint32_t *tags, char *title, uint16_t max, uint16_t *tlen);

/* otp_entry.h */
typedef enum { OTP_SHA1 = 0, OTP_SHA256 = 1, OTP_SHA512 = 2 } otp_algo_t;
typedef struct { uint8_t digits; uint16_t period; otp_algo_t algo; } otp_entry_info_t;
bool otp_entry_has_totp(uint16_t id, otp_entry_info_t *info);
bool otp_entry_code(uint16_t id, uint64_t t, uint32_t *code, otp_entry_info_t *info);

/* rtc_clock.h */
bool rtc_clock_is_set(void);
bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms);
bool rtc_clock_set_unix(uint32_t unix_s);

/* usb.h, usb_cdc.h, usb_core.h, usb_kbd.h, usb_msc.h */
typedef enum { USB_CDC_LINK = 0, USB_CDC_CONSOLE } usb_cdc_port_t;
size_t usb_cdc_read(usb_cdc_port_t port, uint8_t *buf, size_t max);
size_t usb_cdc_write(usb_cdc_port_t port, const uint8_t *buf, size_t len);
size_t usb_cdc_tx_free(usb_cdc_port_t port);
bool usb_cdc_connected(usb_cdc_port_t port);       /* the host has the port open (DTR) */
bool usb_msc_present(void);
bool usb_msc_write_protected(void);
bool usb_is_configured(void);
size_t usb_kbd_type(const char *text, size_t len);
bool usb_kbd_busy(void);
void usb_kbd_abort(void);

/* ui.h */
int ui_link_answer(void);
void ui_link_done(const char *msg1, const char *msg2, bool to_list);
bool ui_link_fill_ask(bool form, const char *site, const char *const *titles, const char *const *users, uint8_t n,
                      const uint8_t *types, uint8_t ntypes, const char *link);
bool ui_link_blocked(const char *looks, const char *site);
bool ui_link_no_entry(const char *site, bool profile);
void ui_link_fill_done(const char *why, uint32_t done, int8_t partial, uint16_t chars_typed, uint16_t chars_total);
void ui_link_flow(uint8_t max_steps, uint8_t ttl_s);
void ui_link_fill_step(uint8_t step, uint8_t max_steps);
bool ui_link_moved(const char *from, const char *to);
uint8_t ui_link_choice(void);
void ui_link_fill(const char *site, const char *entry, const uint8_t *types, uint8_t n, uint32_t done, int8_t typing);
bool ui_link_stopped(void);
void ui_gen_get_options(pwgen_opts_t *o);
bool ui_link_newpw(const char *site, const char *entry);
int ui_link_newpw_answer(void);
void ui_link_newpw_close(const char *m1, const char *m2);
void ui_set_agent(uint8_t level);
void ui_link_done3(const char *m1, const char *m2, const char *m3, bool to_list);

#endif /* FUZZ_STUBS_H */
