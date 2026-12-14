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
#define DUR_MAGIC        0x31445649u              /* "IVD1": duress PIN record (same layout, see below) */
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

/* Duress PIN record: the state record layout with magic DUR_MAGIC, its own salt in salt[] and the verifier
 * SHA-256(K_duress || "InkVault duress v1") in wrapped_key[] (all zero: no duress PIN). K_duress is derived
 * like K_pin (DHUK), so the verifier is worthless off this chip. Records of both kinds share the state pages
 * and one sequence number; firmware without duress PINs ignores these records. */

static vault_state_t state = VAULT_NONE;
static bool crypto_good;
static state_rec_t cur;            /* latest valid state record (no secrets in clear) */
static state_rec_t dur;            /* latest duress record (magic 0: none) */
static uint32_t last_seq;          /* highest sequence number of either kind */
static uint32_t cur_page, cur_slot; /* where the last record (either kind) was written */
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
  memset(&dur, 0, sizeof(dur));
  last_seq = 0;
  for (uint32_t page = 0; page < STATE_PAGES; page++) {
    for (uint32_t slot = 0; slot < RECS_PER_PAGE; slot++) {
      uint32_t off = slot_offset(page, slot);
      if (nvm_is_erased(off, REC_SIZE)) {
        break;                                    /* records are appended in order */
      }
      state_rec_t r;
      if (nvm_read(off, &r, sizeof(r)) != NVM_OK) continue;   /* ECC: torn write */
      if ((r.magic != REC_MAGIC && r.magic != DUR_MAGIC) || r.version != REC_VERSION || rec_crc(&r) != r.crc) continue;
      if (r.seq > last_seq) {
        last_seq = r.seq;
        cur_page = page;                          /* the next record goes after the newest one */
        cur_slot = slot;
      }
      if (r.magic == DUR_MAGIC) {
        if (dur.magic == 0u || r.seq > dur.seq) dur = r;
      } else if (!found || r.seq > cur.seq) {
        cur = r;
        found = true;
      }
    }
  }
  return found;
}

/* Write rec (magic set by the caller; seq/crc filled in here) after the last record; switches to the other
 * page when full. The record is read back before returning. */
static bool append_raw(state_rec_t *rec, bool first, bool *switched)
{
  uint32_t page = first ? 0u : cur_page;
  uint32_t slot = first ? 0u : cur_slot + 1u;

  rec->version = REC_VERSION;
  rec->seq = first ? 1u : last_seq + 1u;
  *switched = false;
  if (slot >= RECS_PER_PAGE || !nvm_is_erased(slot_offset(page, slot), REC_SIZE)) {
    page = (page + 1u) % STATE_PAGES;             /* other page: holds only older records */
    slot = 0;
    if (nvm_erase_page(page) != NVM_OK) return false;
    *switched = true;
  }
  rec->crc = rec_crc(rec);
  if (nvm_program(slot_offset(page, slot), rec, REC_SIZE) != NVM_OK) return false;

  state_rec_t back;
  if (nvm_read(slot_offset(page, slot), &back, sizeof(back)) != NVM_OK ||
      memcmp(&back, rec, sizeof(back)) != 0) {
    return false;
  }
  last_seq = rec->seq;
  cur_page = page;
  cur_slot = slot;
  return true;
}

/* Append a record of either kind. After a page switch the newest record of the other kind is written again
 * on the new page, before the next switch would erase the old one. */
static bool append_kind(state_rec_t *rec, bool first, uint32_t magic)
{
  bool sw = false;
  rec->magic = magic;
  if (!append_raw(rec, first, &sw)) return false;
  if (magic == REC_MAGIC) cur = *rec; else dur = *rec;
  if (sw && !first) {
    state_rec_t other = magic == REC_MAGIC ? dur : cur;
    if (other.magic != 0u) {
      bool sw2 = false;
      if (!append_raw(&other, false, &sw2)) return false;
      if (magic == REC_MAGIC) dur = other; else cur = other;
    }
  }
  return true;
}

static bool append(state_rec_t *rec, bool first)
{
  return append_kind(rec, first, REC_MAGIC);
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

/* The duress verifier of pin under salt. */
static bool duress_verifier(const uint8_t salt[16], const char pin[VAULT_PIN_LEN], uint8_t v[32])
{
  static const char label[] = "InkVault duress v1";
  uint8_t k[32 + sizeof(label) - 1u];
  bool ok = derive_kpin(salt, pin, k);
  memcpy(k + 32, label, sizeof(label) - 1u);
  ok = ok && crypto_sha256(k, sizeof(k), v);
  crypto_wipe(k, sizeof(k));
  return ok;
}

static bool duress_set(void)
{
  static const uint8_t zero[32];
  return dur.magic == DUR_MAGIC && !crypto_equal(dur.wrapped_key, zero, sizeof(zero));
}

/* pin is the duress PIN (constant time; false when none is set). */
static bool is_duress(const char pin[VAULT_PIN_LEN])
{
  uint8_t v[32];
  bool set = duress_set();                         /* derived either way: a wrong PIN takes as long with or without */
  bool hit = duress_verifier(dur.salt, pin, v) && crypto_equal(v, dur.wrapped_key, sizeof(v));
  crypto_wipe(v, sizeof(v));
  return set && hit;
}

/* pin opens the vault (the state record's key unwraps); vk is left untouched. */
static bool is_vault_pin(const char pin[VAULT_PIN_LEN])
{
  uint8_t kpin[32], aad[21], k[VAULT_KEY_LEN];
  bool ok = derive_kpin(cur.salt, pin, kpin);
  if (ok) {
    make_aad(&cur, aad);
    ok = crypto_gcm_decrypt(kpin, cur.nonce, aad, sizeof(aad), cur.wrapped_key, k, VAULT_KEY_LEN, cur.tag);
  }
  crypto_wipe(kpin, sizeof(kpin));
  crypto_wipe(k, sizeof(k));
  return ok;
}

/* The duress PIN was entered: everything in bank 2 is erased, and a new, empty vault with that PIN and the
 * same settings is opened, as if the device had been reset and set up again with it. */
static vault_result_t duress(const char pin[VAULT_PIN_LEN])
{
  uint32_t settings = cur.settings;
  uint8_t ext = cur.settings_ext, ext2 = cur.settings_ext2;
  if (vault_wipe() != VAULT_OK) return VAULT_ERR_FLASH;
  state_rec_t rec;
  memset(&rec, 0, sizeof(rec));
  rec.settings = settings;
  rec.settings_ext = ext;
  rec.settings_ext2 = ext2;
  if (!crypto_random(vk, sizeof(vk)) || !wrap(&rec, pin, vk)) {
    crypto_wipe(vk, sizeof(vk));
    return VAULT_ERR_CRYPTO;
  }
  if (!append(&rec, true)) {
    crypto_wipe(vk, sizeof(vk));
    return VAULT_ERR_FLASH;
  }
  vlog_reset();
  state = VAULT_UNLOCKED;
  return VAULT_OK;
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
  memset(&dur, 0, sizeof(dur));
  last_seq = 0;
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
  if (ok) {
    make_aad(&cur, aad);
    ok = crypto_gcm_decrypt(kpin, cur.nonce, aad, sizeof(aad), cur.wrapped_key, vk, VAULT_KEY_LEN, cur.tag);
  }
  crypto_wipe(kpin, sizeof(kpin));
  /* 2a. Not the PIN: the duress PIN wipes the vault and opens an empty one in its place. */
  if (!ok && is_duress(p)) {
    vault_result_t r = duress(p);
    crypto_wipe(p, sizeof(p));
    return r;
  }
  crypto_wipe(p, sizeof(p));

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

/* The USB drive is ejected before the key is wiped (vdrive.c overrides this). */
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
  if (is_duress(p)) {
    crypto_wipe(p, sizeof(p));
    return VAULT_ERR_SAME_PIN;                    /* the PIN and the duress PIN must differ */
  }
  state_rec_t rec;
  memset(&rec, 0, sizeof(rec));
  rec.settings = cur.settings;
  rec.settings_ext = cur.settings_ext;
  rec.settings_ext2 = cur.settings_ext2;
  vault_result_t res = wrap(&rec, p, vk) ? (append(&rec, false) ? VAULT_OK : VAULT_ERR_FLASH) : VAULT_ERR_CRYPTO;
  crypto_wipe(p, sizeof(p));
  return res;
}

vault_result_t vault_set_duress(const char *pin)
{
  char p[VAULT_PIN_LEN];
  if (state != VAULT_UNLOCKED) return VAULT_ERR_STATE;
  if (!pin_normalise(pin, p)) return VAULT_ERR_PIN_FORMAT;
  vault_result_t res = VAULT_OK;
  state_rec_t rec;
  memset(&rec, 0, sizeof(rec));
  if (is_vault_pin(p)) {
    res = VAULT_ERR_SAME_PIN;
  } else if (!crypto_random(rec.salt, sizeof(rec.salt)) || !duress_verifier(rec.salt, p, rec.wrapped_key)) {
    res = VAULT_ERR_CRYPTO;
  } else if (!append_kind(&rec, false, DUR_MAGIC)) {
    res = VAULT_ERR_FLASH;
  }
  crypto_wipe(p, sizeof(p));
  crypto_wipe(&rec, sizeof(rec));
  return res;
}

vault_result_t vault_clear_duress(void)
{
  if (state != VAULT_UNLOCKED) return VAULT_ERR_STATE;
  if (!duress_set()) return VAULT_OK;
  state_rec_t rec;
  memset(&rec, 0, sizeof(rec));                   /* verifier all zero: no duress PIN */
  return append_kind(&rec, false, DUR_MAGIC) ? VAULT_OK : VAULT_ERR_FLASH;
}

bool vault_duress_on(void)
{
  return state != VAULT_NONE && duress_set();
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
                                   "not allowed now", "flash error", "crypto error", "needs a B4 hold",
                                   "same as the other PIN" };
  return (r <= VAULT_ERR_SAME_PIN) ? n[r] : "?";
}

const char *vault_state_name(vault_state_t s)
{
  return s == VAULT_UNLOCKED ? "UNLOCKED" : s == VAULT_LOCKED ? "locked" : "no vault";
}
