/* Vault key management, see vault.h. */
#include "vault.h"

#include <string.h>

#include "crc32.h"
#include "kconfirm.h"
#include "kernel.h"
#include "settings.h"
#include "crypto.h"
#include "main.h"
#include "nvm.h"
#include "secret_ram.h"
#include "vlog.h"

#define STATE_PAGES      2u                       /* bank-2 pages 0 and 1 */
#define REC_SIZE         96u
#define RECS_PER_PAGE    (NVM_PAGE_SIZE / REC_SIZE)
#define REC_MAGIC        0x31535649u              /* "IVS1" little endian */
#define REC_VERSION      1u
#define VAULT_PAGES      NVM_PAGES                /* wipe erases all of bank 2 */

/* State record, 96 bytes = 6 flash units (written once, never modified). */
typedef struct __attribute__((packed)) {
  uint32_t magic;
  uint32_t seq;
  uint8_t failed;
  uint8_t version;
  uint8_t settings_ext2;   /* third settings byte (settings.h); was an unused flags byte, 0 in old records */
  uint8_t settings_ext;    /* second settings byte (settings.h); was reserved, 0 in old records */
  uint32_t crc;            /* CRC-32 of the record with this field = 0 */
  uint8_t salt[16];
  uint8_t nonce[12];
  uint8_t wrapped_key[32];
  uint8_t tag[16];
  uint32_t settings;       /* settings word (settings.h), 0 = none; was reserved, 0 in old records */
} state_rec_t;

_Static_assert(sizeof(state_rec_t) == REC_SIZE, "state record size");

static vault_state_t state = VAULT_NONE;
static bool crypto_good;
static state_rec_t cur;            /* latest valid record (no secrets in clear) */
static uint32_t cur_page, cur_slot;
static uint8_t vk[VAULT_KEY_LEN] SECRET_RAM;  /* vault key, only while unlocked */

/* ------------------------------------------------------------------ */

static uint32_t rec_crc(const state_rec_t *r)
{
  state_rec_t t = *r;
  t.crc = 0;
  return crc32_update(0, &t, sizeof(t));
}

static uint32_t slot_offset(uint32_t page, uint32_t slot)
{
  return page * NVM_PAGE_SIZE + slot * REC_SIZE;
}

/* Find the newest valid record; returns false if none. */
static bool scan(void)
{
  bool found = false;
  for (uint32_t page = 0; page < STATE_PAGES; page++) {
    for (uint32_t slot = 0; slot < RECS_PER_PAGE; slot++) {
      uint32_t off = slot_offset(page, slot);
      if (nvm_is_erased(off, REC_SIZE)) {
        break;                                    /* records are appended in order */
      }
      state_rec_t r;
      if (nvm_read(off, &r, sizeof(r)) != NVM_OK) continue;   /* ECC: torn write */
      if (r.magic != REC_MAGIC || r.version != REC_VERSION || rec_crc(&r) != r.crc) continue;
      if (!found || r.seq > cur.seq) {
        cur = r;
        cur_page = page;
        cur_slot = slot;
        found = true;
      }
    }
  }
  return found;
}

/* Append rec (seq/crc filled in here) after the current one; switches to
 * the other page when full. The record is read back before returning. */
static bool append(state_rec_t *rec, bool first)
{
  uint32_t page = first ? 0u : cur_page;
  uint32_t slot = first ? 0u : cur_slot + 1u;

  rec->magic = REC_MAGIC;
  rec->version = REC_VERSION;
  rec->seq = first ? 1u : cur.seq + 1u;
  if (slot >= RECS_PER_PAGE || !nvm_is_erased(slot_offset(page, slot), REC_SIZE)) {
    page = (page + 1u) % STATE_PAGES;             /* other page: holds only older records */
    slot = 0;
    if (nvm_erase_page(page) != NVM_OK) return false;
  }
  rec->crc = rec_crc(rec);
  if (nvm_program(slot_offset(page, slot), rec, REC_SIZE) != NVM_OK) return false;

  state_rec_t back;
  if (nvm_read(slot_offset(page, slot), &back, sizeof(back)) != NVM_OK ||
      memcmp(&back, rec, sizeof(back)) != 0) {
    return false;
  }
  cur = *rec;
  cur_page = page;
  cur_slot = slot;
  return true;
}

/* ------------------------------------------------------------------ */

static bool pin_normalise(const char *pin, char out[VAULT_PIN_LEN])
{
  for (uint32_t i = 0; i < VAULT_PIN_LEN; i++) {
    char c = pin[i];
    if (c >= 'a' && c <= 'f') c = (char)(c - 'a' + 'A');
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return false;
    out[i] = c;
  }
  return pin[VAULT_PIN_LEN] == '\0';
}

static bool derive_kpin(const uint8_t salt[16], const char pin[VAULT_PIN_LEN], uint8_t kpin[32])
{
  static const char label[] = "InkVault PIN v1";
  uint8_t buf[16 + VAULT_PIN_LEN + sizeof(label) - 1u];
  uint8_t h[32];
  memcpy(buf, salt, 16);
  memcpy(buf + 16, pin, VAULT_PIN_LEN);
  memcpy(buf + 16 + VAULT_PIN_LEN, label, sizeof(label) - 1u);
  bool ok = crypto_sha256(buf, sizeof(buf), h) && crypto_dhuk_ecb(h, kpin, 32);
  crypto_wipe(buf, sizeof(buf));
  crypto_wipe(h, sizeof(h));
  return ok;
}

static void make_aad(const state_rec_t *r, uint8_t aad[21])
{
  uint32_t m = REC_MAGIC;
  memcpy(aad, &m, 4);
  aad[4] = REC_VERSION;
  memcpy(aad + 5, r->salt, 16);
}

/* Fill salt/nonce/wrapped key/tag of rec for key k under pin. */
static bool wrap(state_rec_t *rec, const char pin[VAULT_PIN_LEN], const uint8_t k[VAULT_KEY_LEN])
{
  uint8_t kpin[32], aad[21];
  bool ok = crypto_random(rec->salt, sizeof(rec->salt)) && crypto_random(rec->nonce, sizeof(rec->nonce)) &&
            derive_kpin(rec->salt, pin, kpin);
  if (ok) {
    make_aad(rec, aad);
    ok = crypto_gcm_encrypt(kpin, rec->nonce, aad, sizeof(aad), k, rec->wrapped_key, VAULT_KEY_LEN, rec->tag);
  }
  crypto_wipe(kpin, sizeof(kpin));
  return ok;
}

/* ------------------------------------------------------------------ */

void vault_init(bool crypto_ok)
{
  crypto_good = crypto_ok;
  crypto_wipe(vk, sizeof(vk));
  state = scan() ? VAULT_LOCKED : VAULT_NONE;
  /* Power lost between the last failed attempt and the wipe: finish it. */
  if (state == VAULT_LOCKED && cur.failed >= VAULT_MAX_ATTEMPTS) {
    (void)vault_wipe();
  }
  if (state != VAULT_NONE) {
    vlog_scan();          /* record index: plaintext metadata only */
  } else {
    vlog_reset();
  }
}

vault_state_t vault_state(void) { return state; }
uint32_t vault_state_seq(void) { return state == VAULT_NONE ? 0u : cur.seq; }

uint8_t vault_attempts_left(void)
{
  if (state == VAULT_NONE) return 0;
  return (cur.failed >= VAULT_MAX_ATTEMPTS) ? 0u : (uint8_t)(VAULT_MAX_ATTEMPTS - cur.failed);
}

const uint8_t *vault_key(void)
{
  return state == VAULT_UNLOCKED ? vk : NULL;
}

bool vault_key_id(uint8_t id[4])
{
  if (state != VAULT_UNLOCKED) return false;
  uint8_t buf[VAULT_KEY_LEN + 2], h[32];
  memcpy(buf, vk, VAULT_KEY_LEN);
  buf[VAULT_KEY_LEN] = 'i';
  buf[VAULT_KEY_LEN + 1] = 'd';
  bool ok = crypto_sha256(buf, sizeof(buf), h);
  crypto_wipe(buf, sizeof(buf));
  if (ok) memcpy(id, h, 4);
  crypto_wipe(h, sizeof(h));
  return ok;
}

vault_result_t vault_wipe(void)
{
  crypto_wipe(vk, sizeof(vk));
  vlog_reset();
  memset(&cur, 0, sizeof(cur));
  state = VAULT_NONE;
  /* page by page, and on to the next page if one fails: a page that cannot be erased (flash error,
   * or write / hide protection placed there by mistake) must not leave the pages after it intact */
  vault_result_t r = VAULT_OK;
  for (uint32_t p = 0; p < VAULT_PAGES; p++) {
    if (nvm_is_erased(p * NVM_PAGE_SIZE, NVM_PAGE_SIZE)) continue;
    if (nvm_erase_page(p) != NVM_OK || !nvm_is_erased(p * NVM_PAGE_SIZE, NVM_PAGE_SIZE)) r = VAULT_ERR_FLASH;
  }
  return r;
}

vault_result_t vault_create(const char *pin)
{
  char p[VAULT_PIN_LEN];
  if (state != VAULT_NONE) return VAULT_ERR_STATE;
  if (!crypto_good) return VAULT_ERR_CRYPTO;
  if (!pin_normalise(pin, p)) return VAULT_ERR_PIN_FORMAT;
  if (vault_wipe() != VAULT_OK) return VAULT_ERR_FLASH;

  state_rec_t rec;
  memset(&rec, 0, sizeof(rec));
  vault_result_t res = VAULT_OK;
  if (!crypto_random(vk, sizeof(vk)) || !wrap(&rec, p, vk)) {
    res = VAULT_ERR_CRYPTO;
  } else if (!append(&rec, true)) {
    res = VAULT_ERR_FLASH;
  }
  crypto_wipe(p, sizeof(p));
  if (res != VAULT_OK) {
    crypto_wipe(vk, sizeof(vk));
    return res;
  }
  state = VAULT_UNLOCKED;
  return VAULT_OK;
}

vault_result_t vault_unlock(const char *pin)
{
  char p[VAULT_PIN_LEN];
  if (state != VAULT_LOCKED) return VAULT_ERR_STATE;
  if (!crypto_good) return VAULT_ERR_CRYPTO;
  if (!pin_normalise(pin, p)) return VAULT_ERR_PIN_FORMAT;   /* format errors cost no attempt */

  /* 1. Count the attempt in flash before looking at the PIN. */
  state_rec_t rec = cur;
  rec.failed = (uint8_t)(cur.failed + 1u);
  if (!append(&rec, false)) {
    crypto_wipe(p, sizeof(p));
    return VAULT_ERR_FLASH;
  }

  /* 2. Derive K_pin and try to unwrap the vault key (the GCM tag is the check). */
  uint8_t kpin[32], aad[21];
  bool ok = derive_kpin(cur.salt, p, kpin);
  crypto_wipe(p, sizeof(p));
  if (ok) {
    make_aad(&cur, aad);
    ok = crypto_gcm_decrypt(kpin, cur.nonce, aad, sizeof(aad), cur.wrapped_key, vk, VAULT_KEY_LEN, cur.tag);
  }
  crypto_wipe(kpin, sizeof(kpin));

  if (ok) {
    /* 3. Success: reset the counter. */
    state_rec_t okrec = cur;
    okrec.failed = 0;
    if (!append(&okrec, false)) {
      crypto_wipe(vk, sizeof(vk));
      return VAULT_ERR_FLASH;
    }
    state = VAULT_UNLOCKED;
    return VAULT_OK;
  }

  crypto_wipe(vk, sizeof(vk));
  if (cur.failed >= VAULT_MAX_ATTEMPTS) {
    (void)vault_wipe();
    return VAULT_ERR_WIPED;
  }
  return VAULT_ERR_BAD_PIN;
}

/* The USB drive is ejected before the key is wiped (ramdisk.c overrides this). */
__attribute__((weak)) void vault_lock_hook(void) {}

void vault_lock(void)
{
  vault_lock_hook();
  crypto_wipe(vk, sizeof(vk));
  if (state == VAULT_UNLOCKED) state = VAULT_LOCKED;
}

vault_result_t vault_change_pin(const char *new_pin)
{
  char p[VAULT_PIN_LEN];
  if (state != VAULT_UNLOCKED) return VAULT_ERR_STATE;
  if (!pin_normalise(new_pin, p)) return VAULT_ERR_PIN_FORMAT;
  state_rec_t rec;
  memset(&rec, 0, sizeof(rec));
  rec.settings = cur.settings;
  rec.settings_ext = cur.settings_ext;
  rec.settings_ext2 = cur.settings_ext2;
  vault_result_t res = wrap(&rec, p, vk) ? (append(&rec, false) ? VAULT_OK : VAULT_ERR_FLASH) : VAULT_ERR_CRYPTO;
  crypto_wipe(p, sizeof(p));
  return res;
}

uint32_t vault_settings(void)
{
  return state == VAULT_NONE ? 0u : cur.settings;
}

uint16_t vault_settings_ext(void)
{
  return state == VAULT_NONE ? 0u : (uint16_t)(cur.settings_ext | (uint16_t)cur.settings_ext2 << 8);
}

vault_result_t vault_save_settings2(uint32_t settings, uint16_t ext)
{
  if (state == VAULT_NONE) return VAULT_ERR_STATE;
  if (settings == cur.settings && ext == vault_settings_ext()) return VAULT_OK;
  /* Locking later (or never) or switching the USB-loss lock off is stored only after the owner held B4
   * on the kernel's band naming the new values (kconfirm.h); stricter values need nothing. */
  if (kernel_serving((const void *)vault_save_settings2) && settings_weaker(cur.settings, vault_settings_ext(), settings, ext)) {
    uint16_t al = 0;
    bool usb = false;
    settings_guard(settings, ext, &al, &usb);
    if (!kconfirm_take(KC_OP_SETTINGS, kconfirm_settings_arg(al, usb))) return VAULT_ERR_HOLD;
  }
  state_rec_t rec = cur;                  /* same key, salt, counter: only the settings change */
  rec.settings = settings;
  rec.settings_ext = (uint8_t)ext;
  rec.settings_ext2 = (uint8_t)(ext >> 8);
  return append(&rec, false) ? VAULT_OK : VAULT_ERR_FLASH;
}

vault_result_t vault_save_settings(uint32_t settings)
{
  return vault_save_settings2(settings, vault_settings_ext());
}

const char *vault_result_name(vault_result_t r)
{
  static const char *const n[] = { "ok", "6 hex symbols needed", "wrong PIN", "wrong PIN: wiped",
                                   "not allowed now", "flash error", "crypto error", "needs a B4 hold" };
  return (r <= VAULT_ERR_HOLD) ? n[r] : "?";
}

const char *vault_state_name(vault_state_t s)
{
  return s == VAULT_UNLOCKED ? "UNLOCKED" : s == VAULT_LOCKED ? "locked" : "no vault";
}
