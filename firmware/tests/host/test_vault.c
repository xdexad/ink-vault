/* Host tests of the vault PIN attempt counter and wipe (app/vault/vault.c).
 *
 * The real vault.c and crc32.c are linked against:
 *   - a fake flash bank 2 (64 x 8 KB in RAM; erase = 0xFF, program only into erased
 *     16-byte units, like the real nvm.c),
 *   - a fake crypto layer (deterministic, NOT cryptography: a wrong key fails the tag),
 *   - vlog_scan / vlog_reset stubs that only count calls.
 * A "reboot" is vault_init() again with the fake flash kept. The fake crypto can
 * also cut the power (longjmp) in the middle of a PIN check. All values are synthetic. */
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include "crc32.h"
#include "crypto.h"
#include "kconfirm.h"
#include "nvm.h"
#include "settings.h"
#include "vault.h"
#include "vlog.h"

static int failures, checks;

#define CHECK(cond, msg) do { checks++; if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); failures++; } } while (0)

/* ---- fake flash (bank 2) ----------------------------------------------- */

static uint8_t flash[NVM_SIZE];
static uint32_t n_programs, n_erases;
static int last_prog_failed = -1;     /* "failed" byte of the last state record programmed */

#define STATE_AREA      (2u * NVM_PAGE_SIZE)   /* vault.c: state records live in pages 0 and 1 */
#define REC_SIZE        96u
#define REC_FAILED_OFF  8u                     /* magic u32, seq u32, failed u8 */

static int stuck_page = -1;           /* this page refuses to erase (write-protected / faulty) */

nvm_status_t nvm_erase_page(uint32_t page)
{
  if (page >= NVM_PAGES) return NVM_ERR_RANGE;
  if ((int)page == stuck_page) return NVM_ERR_FLASH;
  memset(flash + page * NVM_PAGE_SIZE, 0xFF, NVM_PAGE_SIZE);
  n_erases++;
  return NVM_OK;
}

bool nvm_is_erased(uint32_t offset, size_t len)
{
  if (offset > NVM_SIZE || len > NVM_SIZE - offset) return false;
  for (size_t i = 0; i < len; i++) {
    if (flash[offset + i] != 0xFF) return false;
  }
  return true;
}

nvm_status_t nvm_program(uint32_t offset, const void *data, size_t len)
{
  if ((offset % NVM_UNIT) != 0 || (len % NVM_UNIT) != 0 || offset > NVM_SIZE || len > NVM_SIZE - offset) {
    return NVM_ERR_RANGE;
  }
  if (!nvm_is_erased(offset, len)) return NVM_ERR_NOT_ERASED;   /* each unit is written once per erase */
  memcpy(flash + offset, data, len);
  n_programs++;
  if (offset < STATE_AREA && len == REC_SIZE) last_prog_failed = ((const uint8_t *)data)[REC_FAILED_OFF];
  return NVM_OK;
}

nvm_status_t nvm_read(uint32_t offset, void *buf, size_t len)
{
  if (offset > NVM_SIZE || len > NVM_SIZE - offset) return NVM_ERR_RANGE;
  memcpy(buf, flash + offset, len);
  return NVM_OK;
}

static bool bank_erased(void) { return nvm_is_erased(0, NVM_SIZE); }

/* ---- fake crypto --------------------------------------------------------- */

/* Order probe: what the flash looked like when the PIN was first looked at. */
static uint32_t kdf_calls, decrypt_calls;
static uint32_t progs_at_first_kdf;
static int failed_at_first_kdf;
static bool kdf_seen;
static uint32_t progs_at_decrypt;

/* Power cut: the next crypto_sha256 call does not return. */
static jmp_buf cut_env;
static volatile int cut_pending;

static void probe_reset(void)
{
  kdf_seen = false;
  progs_at_first_kdf = 0;
  failed_at_first_kdf = -1;
  progs_at_decrypt = 0;
}

static void mix(const uint8_t *const parts[], const size_t lens[], int n, uint8_t out[32])
{
  for (int r = 0; r < 4; r++) {
    uint64_t h = 1469598103934665603ull ^ (uint64_t)((uint64_t)r * 0x9E3779B97F4A7C15ull);
    for (int k = 0; k < n; k++) {
      for (size_t i = 0; i < lens[k]; i++) { h ^= parts[k][i]; h *= 1099511628211ull; }
      h ^= (uint64_t)lens[k] * 0xFF51AFD7ED558CCDull;
      h *= 1099511628211ull;
    }
    for (int i = 0; i < 8; i++) out[r * 8 + i] = (uint8_t)(h >> (8 * i));
  }
}

bool crypto_random(void *buf, size_t len)
{
  static uint32_t ctr = 0x5EED0000u;
  uint8_t *p = buf;
  for (size_t i = 0; i < len; i++) {
    ctr = ctr * 1664525u + 1013904223u;
    p[i] = (uint8_t)(ctr >> 24);
  }
  return true;
}

bool crypto_sha256(const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN])
{
  kdf_calls++;
  if (!kdf_seen) {
    kdf_seen = true;
    progs_at_first_kdf = n_programs;
    failed_at_first_kdf = last_prog_failed;
  }
  if (cut_pending) {
    cut_pending = 0;
    longjmp(cut_env, 1);
  }
  const uint8_t *p[1] = { data };
  size_t l[1] = { len };
  mix(p, l, 1, out);
  return true;
}

bool crypto_dhuk_ecb(const void *in, void *out, size_t len)
{
  static const uint8_t device_key[16] = { 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7,
                                          0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF };
  const uint8_t *s = in;
  uint8_t *d = out;
  if (len % 16u) return false;
  for (size_t i = 0; i < len; i++) d[i] = (uint8_t)(s[i] ^ device_key[i % 16u] ^ (uint8_t)(i * 37u));
  return true;
}

static void stream(const uint8_t key[32], const uint8_t nonce[12], uint8_t *buf, size_t len)
{
  uint8_t blk[32];
  for (size_t off = 0; off < len; off += 32) {
    uint8_t cnt[4] = { (uint8_t)(off >> 5), (uint8_t)(off >> 13), 0, 0 };
    const uint8_t *p[3] = { key, nonce, cnt };
    size_t l[3] = { 32, 12, 4 };
    mix(p, l, 3, blk);
    for (size_t i = 0; i < 32 && off + i < len; i++) buf[off + i] ^= blk[i];
  }
}

static void tag_of(const uint8_t key[32], const uint8_t nonce[12], const void *aad, size_t aad_len,
                   const void *ct, size_t len, uint8_t tag[16])
{
  uint8_t h[32];
  const uint8_t *p[4] = { key, nonce, aad, ct };
  size_t l[4] = { 32, 12, aad_len, len };
  mix(p, l, 4, h);
  memcpy(tag, h, 16);
}

bool crypto_gcm_encrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        uint8_t tag[CRYPTO_GCM_TAG])
{
  memmove(out, in, len);
  stream(key, nonce, out, len);
  tag_of(key, nonce, aad, aad_len, out, len, tag);
  return true;
}

bool crypto_gcm_decrypt(const uint8_t key[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE],
                        const void *aad, size_t aad_len, const void *in, void *out, size_t len,
                        const uint8_t tag[CRYPTO_GCM_TAG])
{
  uint8_t t[16];
  decrypt_calls++;
  progs_at_decrypt = n_programs;
  tag_of(key, nonce, aad, aad_len, in, len, t);
  if (memcmp(t, tag, 16) != 0) {
    memset(out, 0, len);
    return false;
  }
  memmove(out, in, len);
  stream(key, nonce, out, len);
  return true;
}

bool crypto_equal(const void *a, const void *b, size_t len)
{
  return memcmp(a, b, len) == 0;
}

void crypto_wipe(void *p, size_t len)
{
  volatile uint8_t *v = p;
  while (len--) *v++ = 0;
}

/* ---- vlog stubs ---------------------------------------------------------- */

static uint32_t vlog_scans, vlog_resets;
void vlog_scan(void) { vlog_scans++; }
void vlog_reset(void) { vlog_resets++; }

/* ---- helpers --------------------------------------------------------------- */

static const char *const PIN_OK = "000000";
static const char *const PIN_BAD = "111111";
static const char *cut_pin;

/* vault_unlock(cut_pin) with the power cut at the first PIN derivation; returns 1 if it was cut. */
static int unlock_with_power_cut(void)
{
  cut_pending = 1;
  if (setjmp(cut_env) == 0) {
    (void)vault_unlock(cut_pin);
    cut_pending = 0;
    return 0;
  }
  return 1;
}

/* One wrong-PIN attempt with the order probe: the counter record must be in
 * flash (failed = before + 1) before the PIN is derived or the key unwrapped. */
static vault_result_t unlock_probed(const char *pin, int failed_before, const char *what)
{
  char msg[128];
  uint32_t progs_before = n_programs;
  probe_reset();
  vault_result_t r = vault_unlock(pin);
  snprintf(msg, sizeof(msg), "%s: counter record programmed before the PIN derivation", what);
  CHECK(kdf_seen && progs_at_first_kdf == progs_before + 1u, msg);
  snprintf(msg, sizeof(msg), "%s: counter in flash = %d at the PIN derivation", what, failed_before + 1);
  CHECK(failed_at_first_kdf == failed_before + 1, msg);
  snprintf(msg, sizeof(msg), "%s: key unwrap only after the counter write", what);
  CHECK(progs_at_decrypt >= progs_before + 1u, msg);
  return r;
}

/* ---- tests ------------------------------------------------------------------- */

int main(void)
{
  uint8_t key0[VAULT_KEY_LEN];

  /* crc32.c is linked for real: known answer. */
  CHECK(crc32_update(0, "123456789", 9) == 0xCBF43926u, "crc32 check value");

  /* Blank flash: no vault. */
  memset(flash, 0xFF, sizeof(flash));
  vault_init(true);
  CHECK(vault_state() == VAULT_NONE, "blank NVM: no vault");
  CHECK(vault_attempts_left() == 0, "blank NVM: attempts 0");
  CHECK(vault_key() == NULL, "blank NVM: no key");
  CHECK(vlog_resets == 1 && vlog_scans == 0, "blank NVM: vlog reset, not scanned");
  CHECK(vault_unlock(PIN_OK) == VAULT_ERR_STATE, "unlock without a vault");

  /* Create. */
  CHECK(vault_create("00000") == VAULT_ERR_PIN_FORMAT, "create: 5 symbols");
  CHECK(vault_create(PIN_OK) == VAULT_OK, "create 000000");
  CHECK(vault_state() == VAULT_UNLOCKED, "create: unlocked");
  CHECK(vault_key() != NULL, "create: key available");
  CHECK(vault_attempts_left() == VAULT_MAX_ATTEMPTS, "create: 3 attempts");
  CHECK(!bank_erased(), "create: state record in flash");
  CHECK(vault_create(PIN_OK) == VAULT_ERR_STATE, "create twice");
  if (vault_key()) memcpy(key0, vault_key(), sizeof(key0));
  else memset(key0, 0, sizeof(key0));

  /* Settings: locking later / never or the usb lock off needs the owner's hold when the application
   * stores it (kconfirm.h, KC_OP_SETTINGS); stricter values and kernel-internal saves do not. */
  {
    extern bool kernel_stub_serving, kconfirm_stub_deny;
    settings_t st;
    settings_defaults(&st);
    st.autolock = 2u;                                   /* 60 s */
    st.usb_lock = true;
    uint16_t ext = settings_pack_ext(&st);
    CHECK(vault_save_settings2(settings_pack(&st), ext) == VAULT_OK, "settings: 60 s stored");
    kernel_stub_serving = true;
    kconfirm_stub_deny = true;
    st.autolock = 1u;                                   /* 30 s: stricter */
    CHECK(vault_save_settings2(settings_pack(&st), ext) == VAULT_OK, "settings: stricter auto-lock without a hold");
    st.autolock = 4u;                                   /* 300 s: weaker */
    CHECK(vault_save_settings2(settings_pack(&st), ext) == VAULT_ERR_HOLD, "settings: later auto-lock needs a hold");
    st.autolock = 0u;                                   /* off */
    CHECK(vault_save_settings2(settings_pack(&st), ext) == VAULT_ERR_HOLD, "settings: auto-lock off needs a hold");
    st.autolock = 1u;
    st.usb_lock = false;
    CHECK(vault_save_settings2(settings_pack(&st), settings_pack_ext(&st)) == VAULT_ERR_HOLD,
          "settings: usb lock off needs a hold");
    kconfirm_stub_deny = false;                         /* the owner held B4 */
    CHECK(vault_save_settings2(settings_pack(&st), settings_pack_ext(&st)) == VAULT_OK, "settings: usb lock off held");
    kconfirm_stub_deny = true;
    st.autolock = 5u;
    kernel_stub_serving = false;                        /* the kernel itself (restore of a backup) */
    CHECK(vault_save_settings2(settings_pack(&st), settings_pack_ext(&st)) == VAULT_OK, "settings: kernel-internal save");
    kconfirm_stub_deny = false;
  }

  /* Lock. */
  vault_lock();
  CHECK(vault_state() == VAULT_LOCKED, "lock: locked");
  CHECK(vault_key() == NULL, "lock: key NULL");
  CHECK(vault_attempts_left() == 3, "lock: 3 attempts");

  /* Reboot: still a locked vault. */
  vault_init(true);
  CHECK(vault_state() == VAULT_LOCKED, "reboot: locked");
  CHECK(vlog_scans == 1, "reboot: vlog scanned");
  CHECK(vault_attempts_left() == 3, "reboot: 3 attempts");

  /* Badly formatted PINs cost no attempt and write nothing. */
  {
    static const char *const bad[] = { "", "00000", "0000000", "00000G", "12 456", "-12345", "abcdeg" };
    uint32_t progs = n_programs;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
      char msg[64];
      snprintf(msg, sizeof(msg), "format error for \"%s\"", bad[i]);
      CHECK(vault_unlock(bad[i]) == VAULT_ERR_PIN_FORMAT, msg);
    }
    CHECK(vault_attempts_left() == 3, "format errors: attempts unchanged (3)");
    CHECK(vault_state() == VAULT_LOCKED, "format errors: still locked");
    CHECK(n_programs == progs, "format errors: no flash write");
  }

  /* Two wrong PINs. */
  CHECK(unlock_probed(PIN_BAD, 0, "wrong #1") == VAULT_ERR_BAD_PIN, "wrong #1: bad PIN");
  CHECK(vault_attempts_left() == 2, "wrong #1: 2 left");
  CHECK(vault_state() == VAULT_LOCKED && vault_key() == NULL, "wrong #1: locked, no key");
  CHECK(unlock_probed("ABCDEF", 1, "wrong #2") == VAULT_ERR_BAD_PIN, "wrong #2: bad PIN");
  CHECK(vault_attempts_left() == 1, "wrong #2: 1 left");

  /* Reboot keeps the counter. */
  vault_init(true);
  CHECK(vault_state() == VAULT_LOCKED, "reboot after 2 wrong: locked");
  CHECK(vault_attempts_left() == 1, "reboot after 2 wrong: 1 left");

  /* Correct PIN: unlocked with the same key, counter reset. */
  probe_reset();
  CHECK(vault_unlock(PIN_OK) == VAULT_OK, "correct PIN after 2 wrong");
  CHECK(failed_at_first_kdf == 3, "correct PIN: attempt counted (3) before the check");
  CHECK(vault_state() == VAULT_UNLOCKED, "correct PIN: unlocked");
  CHECK(vault_key() != NULL && memcmp(vault_key(), key0, sizeof(key0)) == 0, "correct PIN: same vault key");
  CHECK(vault_attempts_left() == 3, "correct PIN: attempts reset to 3");
  CHECK(last_prog_failed == 0, "correct PIN: counter 0 in flash");
  vault_init(true);
  CHECK(vault_state() == VAULT_LOCKED && vault_attempts_left() == 3, "reboot after success: locked, 3 left");

  CHECK(vault_unlock(PIN_OK) == VAULT_OK, "unlock again");
  vault_lock();

  /* Power cut during the PIN check: the attempt still counts after the reboot. */
  cut_pin = PIN_OK;
  probe_reset();
  CHECK(unlock_with_power_cut() == 1, "power cut happened");
  CHECK(failed_at_first_kdf == 1, "power cut: counter 1 was in flash");
  vault_init(true);
  CHECK(vault_state() == VAULT_LOCKED && vault_attempts_left() == 2, "power cut: 2 left after reboot");
  CHECK(vault_unlock(PIN_OK) == VAULT_OK && vault_attempts_left() == 3, "power cut: correct PIN resets");
  vault_lock();

  /* Three wrong PINs: wiped. Put something into a record page to see the whole bank go. */
  {
    uint8_t blob[32];
    memset(blob, 0x5A, sizeof(blob));
    CHECK(nvm_program(10u * NVM_PAGE_SIZE, blob, sizeof(blob)) == NVM_OK, "test blob in page 10");
  }
  CHECK(unlock_probed(PIN_BAD, 0, "wipe #1") == VAULT_ERR_BAD_PIN && vault_attempts_left() == 2, "wipe #1: 2 left");
  CHECK(unlock_probed(PIN_BAD, 1, "wipe #2") == VAULT_ERR_BAD_PIN && vault_attempts_left() == 1, "wipe #2: 1 left");
  {
    uint32_t resets = vlog_resets;
    CHECK(unlock_probed("222222", 2, "wipe #3") == VAULT_ERR_WIPED, "third wrong PIN: wiped");
    CHECK(vlog_resets == resets + 1, "wiped: vlog reset");
  }
  CHECK(vault_state() == VAULT_NONE, "wiped: no vault");
  CHECK(vault_attempts_left() == 0, "wiped: attempts 0");
  CHECK(vault_key() == NULL, "wiped: no key");
  CHECK(bank_erased(), "wiped: all 64 vault pages erased");
  CHECK(vault_unlock(PIN_OK) == VAULT_ERR_STATE, "wiped: unlock not allowed");
  vault_init(true);
  CHECK(vault_state() == VAULT_NONE, "reboot after wipe: no vault");

  /* Power cut at the last attempt (counter 3 written, wipe not done): the next boot finishes the wipe. */
  CHECK(vault_create(PIN_OK) == VAULT_OK, "create again");
  vault_lock();
  CHECK(vault_unlock(PIN_BAD) == VAULT_ERR_BAD_PIN, "cut test: wrong #1");
  CHECK(vault_unlock(PIN_BAD) == VAULT_ERR_BAD_PIN, "cut test: wrong #2");
  cut_pin = PIN_OK;                       /* even the right PIN: the cut comes before the check */
  probe_reset();
  CHECK(unlock_with_power_cut() == 1, "power cut at the last attempt");
  CHECK(failed_at_first_kdf == 3, "last attempt: counter 3 in flash");
  CHECK(!bank_erased(), "last attempt: not yet erased (power cut)");
  vault_init(true);
  CHECK(vault_state() == VAULT_NONE, "boot after the cut: wipe finished, no vault");
  CHECK(bank_erased(), "boot after the cut: bank erased");

  /* One page cannot be erased: the wipe reports it but still erases every other page. */
  CHECK(vault_create(PIN_OK) == VAULT_OK, "create for the stuck-page wipe");
  for (uint32_t p = 2; p < NVM_PAGES; p++) flash[p * NVM_PAGE_SIZE + 5u] = 0x00;   /* data in every page */
  stuck_page = 10;
  CHECK(vault_wipe() == VAULT_ERR_FLASH, "stuck page: wipe reports the flash error");
  {
    bool others = true;
    for (uint32_t p = 0; p < NVM_PAGES; p++) {
      if (p != 10u && !nvm_is_erased(p * NVM_PAGE_SIZE, NVM_PAGE_SIZE)) others = false;
    }
    CHECK(others, "stuck page: all other pages erased, also those after it");
  }
  stuck_page = -1;
  CHECK(vault_wipe() == VAULT_OK && bank_erased(), "stuck page released: wipe completes");
  vault_init(true);

  /* Duress PIN: a second PIN that erases the vault and opens an empty one in its place. */
  {
    CHECK(vault_create(PIN_OK) == VAULT_OK, "duress: create");
    if (vault_key()) memcpy(key0, vault_key(), sizeof(key0));
    settings_t st;
    settings_defaults(&st);
    st.autolock = 3u;
    CHECK(vault_save_settings2(settings_pack(&st), settings_pack_ext(&st)) == VAULT_OK, "duress: settings");
    uint32_t set0 = vault_settings();
    CHECK(!vault_duress_on(), "duress: none at first");
    CHECK(vault_set_duress(PIN_OK) == VAULT_ERR_SAME_PIN, "duress: the PIN itself is refused");
    CHECK(vault_set_duress("D0D0") == VAULT_ERR_PIN_FORMAT, "duress: format");
    CHECK(vault_set_duress("d0d0d0") == VAULT_OK && vault_duress_on(), "duress: set");
    CHECK(vault_change_pin("D0D0D0") == VAULT_ERR_SAME_PIN, "duress: the PIN cannot become the duress PIN");
    uint8_t blob[32];
    memset(blob, 0x5A, sizeof(blob));
    CHECK(nvm_program(10u * NVM_PAGE_SIZE, blob, sizeof(blob)) == NVM_OK, "duress: entries stand-in in page 10");
    /* many state records: page switches must carry the duress record along */
    for (unsigned i = 0; i < 200u; i++) {
      st.autolock = (uint8_t)(1u + i % 4u);
      (void)vault_save_settings2(settings_pack(&st), settings_pack_ext(&st));
    }
    st.autolock = 3u;
    CHECK(vault_save_settings2(settings_pack(&st), settings_pack_ext(&st)) == VAULT_OK, "duress: settings back");
    vault_lock();
    vault_init(true);
    CHECK(vault_state() == VAULT_LOCKED && vault_duress_on(), "duress: kept over page switches and a reboot");
    CHECK(vault_unlock(PIN_BAD) == VAULT_ERR_BAD_PIN && vault_attempts_left() == 2, "duress: a wrong PIN still counts");
    CHECK(vault_unlock(PIN_OK) == VAULT_OK && vault_key() && memcmp(vault_key(), key0, sizeof(key0)) == 0,
          "duress: the PIN opens the same vault");
    vault_lock();
    CHECK(vault_unlock(PIN_BAD) == VAULT_ERR_BAD_PIN, "duress: wrong #1");
    CHECK(vault_unlock(PIN_BAD) == VAULT_ERR_BAD_PIN && vault_attempts_left() == 1, "duress: wrong #2, 1 left");
    uint32_t resets = vlog_resets;
    CHECK(vault_unlock("D0D0D0") == VAULT_OK, "duress PIN at the last attempt: opens");
    CHECK(vault_state() == VAULT_UNLOCKED && vault_key() && memcmp(vault_key(), key0, sizeof(key0)) != 0,
          "duress: a new vault key");
    CHECK(nvm_is_erased(10u * NVM_PAGE_SIZE, NVM_PAGE_SIZE) && vlog_resets > resets, "duress: the entries are gone");
    CHECK(vault_attempts_left() == 3 && !vault_duress_on(), "duress: fresh vault, 3 attempts, no duress PIN");
    CHECK(vault_settings() == set0, "duress: the settings look the same");
    vault_lock();
    vault_init(true);
    CHECK(vault_unlock(PIN_OK) == VAULT_ERR_BAD_PIN, "duress: the old PIN no longer opens anything");
    CHECK(vault_unlock("d0d0d0") == VAULT_OK, "duress: the new vault opens with the duress PIN");
    CHECK(vault_set_duress("111111") == VAULT_OK && vault_clear_duress() == VAULT_OK && !vault_duress_on(),
          "duress: set and removed");
    vault_lock();
    CHECK(vault_unlock("111111") == VAULT_ERR_BAD_PIN, "duress: a removed duress PIN is a wrong PIN");
    CHECK(vault_unlock("D0D0D0") == VAULT_OK, "duress: unlock for the end");
    CHECK(vault_wipe() == VAULT_OK && bank_erased(), "duress: wiped");
    vault_init(true);
  }

  /* No crypto (self-test failed): nothing is allowed. */
  vault_init(false);
  CHECK(vault_create(PIN_OK) == VAULT_ERR_CRYPTO, "create without crypto");

  printf("vault: %s (%d checks, %d failures)\n", failures ? "FAILED" : "ok", checks, failures);
  return failures ? 1 : 0;
}
