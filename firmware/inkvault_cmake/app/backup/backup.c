/* Portable encrypted backup, see backup.h. */
#include "backup.h"

#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "kconfirm.h"
#include "kernel.h"
#include "main.h"
#include "pwgen.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"
#include "wordlist.h"
#include "secret_ram.h"

#define HDR_MAGIC     "IVB1"
#define HDR_VERSION   1u
#define KDF_PBKDF2    1u
#define AAD_HDR       44u                  /* header bytes covered by every tag */
#define AAD_LEN       (AAD_HDR + 6u)       /* + index u32 + flags u8 + len u8 */
#define PREFIX_LEN    8u
#define KEYREC_VER    1u
#define KEYREC_LEN    56u
#define ITER_MIN      1000u
#define ITER_MAX      10000000u

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t get32(const uint8_t *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool rng(void *buf, size_t len) { return crypto_random(buf, len); }

/* ------------------------------------------------------------------ */
/* Words                                                               */

bool backup_words_new(uint16_t idx[BACKUP_WORDS])
{
  for (unsigned i = 0; i < BACKUP_WORDS; i++) {
    uint32_t v;
    if (!pwgen_uniform(rng, BACKUP_WORD_COUNT, &v)) {
      crypto_wipe(idx, BACKUP_WORDS * sizeof(idx[0]));
      return false;
    }
    idx[i] = (uint16_t)v;
  }
  return true;
}

bool backup_words_phrase(const uint16_t idx[BACKUP_WORDS], char out[64])
{
  char w[BACKUP_WORDS][WORDLIST_MAXLEN + 1u];
  bool ok = wordlist_get_many(idx, BACKUP_WORDS, w);
  size_t n = 0;
  for (unsigned i = 0; ok && i < BACKUP_WORDS; i++) {
    size_t l = strlen(w[i]);
    if (i) out[n++] = ' ';
    memcpy(&out[n], w[i], l);
    n += l;
  }
  out[n] = '\0';
  crypto_wipe(w, sizeof(w));
  return ok;
}

/* ------------------------------------------------------------------ */
/* PBKDF2-HMAC-SHA256, one 32-byte block, a slice per call             */

static struct {
  bool running;
  bool done;
  char pass[64];
  uint8_t plen;
  uint8_t salt[BACKUP_SALT_LEN];
  uint32_t iters, count;
  uint8_t u[CRYPTO_SHA256_LEN];
  uint8_t t[CRYPTO_SHA256_LEN];
} kdf SECRET_RAM;

void backup_kdf_abort(void)
{
  crypto_wipe(&kdf, sizeof(kdf));
}

static bool kdf_start(const uint16_t idx[BACKUP_WORDS], const uint8_t salt[BACKUP_SALT_LEN], uint32_t iters)
{
  backup_kdf_abort();
  if (!backup_words_phrase(idx, kdf.pass)) return false;
  kdf.plen = (uint8_t)strlen(kdf.pass);
  memcpy(kdf.salt, salt, BACKUP_SALT_LEN);
  kdf.iters = iters;
  uint8_t m[BACKUP_SALT_LEN + 4u];
  memcpy(m, salt, BACKUP_SALT_LEN);
  m[BACKUP_SALT_LEN] = 0;
  m[BACKUP_SALT_LEN + 1u] = 0;
  m[BACKUP_SALT_LEN + 2u] = 0;
  m[BACKUP_SALT_LEN + 3u] = 1;                       /* INT(1), big endian */
  if (!crypto_hmac_sha256(kdf.pass, kdf.plen, m, sizeof(m), kdf.u)) {
    backup_kdf_abort();
    return false;
  }
  memcpy(kdf.t, kdf.u, sizeof(kdf.t));
  kdf.count = 1;
  kdf.running = true;
  return true;
}

int backup_kdf_step(uint32_t budget_ms)
{
  if (kdf.done) return 1;
  if (!kdf.running) return -1;
  uint32_t t0 = HAL_GetTick();
  while (kdf.count < kdf.iters) {
    if (!crypto_hmac_sha256(kdf.pass, kdf.plen, kdf.u, sizeof(kdf.u), kdf.u)) {
      backup_kdf_abort();
      return -1;
    }
    for (unsigned i = 0; i < sizeof(kdf.t); i++) kdf.t[i] ^= kdf.u[i];
    kdf.count++;
    if ((kdf.count & 31u) == 0u && (HAL_GetTick() - t0) >= budget_ms) return 0;
  }
  kdf.running = false;
  kdf.done = true;
  crypto_wipe(kdf.pass, sizeof(kdf.pass));
  crypto_wipe(kdf.u, sizeof(kdf.u));
  return 1;
}

uint8_t backup_kdf_percent(void)
{
  if (kdf.done) return 100u;
  if (!kdf.running || kdf.iters == 0u) return 0u;
  return (uint8_t)((uint64_t)kdf.count * 100u / kdf.iters);
}

bool backup_kdf_running(void) { return kdf.running; }

/* Take the finished key (and forget the context). */
static bool kdf_take(uint8_t key[CRYPTO_KEY256])
{
  bool ok = kdf.done;
  if (ok) memcpy(key, kdf.t, CRYPTO_KEY256);
  backup_kdf_abort();
  return ok;
}

/* ------------------------------------------------------------------ */
/* The key record (system record of the vault)                         */

typedef struct {
  uint32_t iters;
  uint8_t salt[BACKUP_SALT_LEN];
  uint8_t key[CRYPTO_KEY256];
} keyrec_t;

static bool key_load(keyrec_t *k)
{
  uint8_t b[KEYREC_LEN];
  uint16_t n = 0;
  bool ok = vlog_sys_get(b, sizeof(b), &n) == VLOG_OK && n == KEYREC_LEN && b[0] == KEYREC_VER &&
            b[1] == KDF_PBKDF2;
  if (ok) {
    k->iters = get32(&b[4]);
    memcpy(k->salt, &b[8], BACKUP_SALT_LEN);
    memcpy(k->key, &b[24], CRYPTO_KEY256);
  }
  crypto_wipe(b, sizeof(b));
  return ok;
}

static backup_result_t key_save(const keyrec_t *k)
{
  uint8_t b[KEYREC_LEN];
  memset(b, 0, sizeof(b));
  b[0] = KEYREC_VER;
  b[1] = KDF_PBKDF2;
  put32(&b[4], k->iters);
  memcpy(&b[8], k->salt, BACKUP_SALT_LEN);
  memcpy(&b[24], k->key, CRYPTO_KEY256);
  vlog_result_t r = vlog_sys_put(b, sizeof(b));
  crypto_wipe(b, sizeof(b));
  if (r == VLOG_ERR_LOCKED) return BACKUP_ERR_LOCKED;
  return r == VLOG_OK ? BACKUP_OK : BACKUP_ERR_VAULT;
}

bool backup_key_exists(void)
{
  return vault_key() != NULL && vlog_sys_exists();
}

static struct {
  bool pending;
  uint8_t salt[BACKUP_SALT_LEN];
} setup SECRET_RAM;

bool backup_setup_start(const uint16_t idx[BACKUP_WORDS])
{
  backup_abort();
  if (vault_key() == NULL || !crypto_random(setup.salt, sizeof(setup.salt))) return false;
  setup.pending = kdf_start(idx, setup.salt, BACKUP_ITERATIONS);
  return setup.pending;
}

backup_result_t backup_key_store(void)
{
  if (!setup.pending || vault_key() == NULL) return BACKUP_ERR_STATE;
  keyrec_t k;
  k.iters = kdf.iters;
  memcpy(k.salt, setup.salt, sizeof(k.salt));
  backup_result_t r = kdf_take(k.key) ? key_save(&k) : BACKUP_ERR_STATE;
  crypto_wipe(&k, sizeof(k));
  crypto_wipe(&setup, sizeof(setup));
  return r;
}

/* ------------------------------------------------------------------ */
/* Records                                                             */

/* Shared by export and restore (only one runs at a time). */
static uint8_t ent[5u + VLOG_MAX_DATA] SECRET_RAM;     /* [id u16][type u8][len u16][TLV] */
static uint8_t chunk[BACKUP_CHUNK] SECRET_RAM;
static uint8_t twin[VLOG_MAX_DATA] SECRET_RAM;          /* merge: an entry here, compared with the backup's */

static void nonce_of(const uint8_t prefix[PREFIX_LEN], uint32_t index, uint8_t n[CRYPTO_GCM_NONCE])
{
  memcpy(n, prefix, PREFIX_LEN);
  n[8] = (uint8_t)(index >> 24);
  n[9] = (uint8_t)(index >> 16);
  n[10] = (uint8_t)(index >> 8);
  n[11] = (uint8_t)index;
}

/* Key check: the tag of an empty message under nonce prefix || FFFFFFFF. */
static bool kcv(const uint8_t key[CRYPTO_KEY256], const uint8_t *hdr, uint8_t out[CRYPTO_GCM_TAG])
{
  uint8_t n[CRYPTO_GCM_NONCE];
  uint8_t dummy[4];
  nonce_of(&hdr[28], 0xFFFFFFFFu, n);
  return crypto_gcm_encrypt(key, n, hdr, AAD_HDR, dummy, dummy, 0, out);
}

static void aad_of(uint8_t aad[AAD_LEN], const uint8_t *hdr, uint32_t index, uint8_t flags, uint8_t len)
{
  memcpy(aad, hdr, AAD_HDR);
  put32(&aad[AAD_HDR], index);
  aad[AAD_HDR + 4u] = flags;
  aad[AAD_HDR + 5u] = len;
}

/* A TLV field list must parse exactly. */
static bool tlv_ok(const uint8_t *p, uint16_t n)
{
  uint32_t i = 0;
  while (i + 3u <= n) i += 3u + get16(&p[i + 1]);
  return i == n;
}

/* Entries that go into a backup: everything except ENTRY_KEY records (a smart-card
 * private key never leaves the device, not even encrypted in a backup) and passkeys (their keys come
 * from this chip and this vault: on another device or a new vault they could not sign). */
static uint16_t next_exportable(uint16_t id)
{
  for (id = vlog_next(id); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0;
    if (!vlog_exists(id, &type, NULL) || (type != ENTRY_KEY && type != ENTRY_PASSKEY)) return id;
  }
  return 0;
}

/* A smart-card key record or a passkey is on the device (a restore deletes them: shown on RESTORE). */
bool backup_device_has_key(void)
{
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0;
    if (vlog_exists(id, &type, NULL) && (type == ENTRY_KEY || type == ENTRY_PASSKEY)) return true;
  }
  return false;
}

uint16_t backup_entry_count(void)
{
  uint16_t n = 0;
  for (uint16_t id = next_exportable(0); id != 0u; id = next_exportable(id)) n++;
  return n;
}

/* ------------------------------------------------------------------ */
/* Export                                                              */

static struct {
  bool active;
  bool finished;                       /* the last record was produced */
  uint8_t hdr[BACKUP_HDR_LEN];
  uint8_t key[CRYPTO_KEY256];
  uint32_t next;
  uint16_t cur_id;
  uint16_t ent_len, ent_off;
  bool end;
  uint8_t last[BACKUP_REC_MAX];        /* the record made last (may be asked again) */
  uint16_t last_len;
  bool last_final;
} ex SECRET_RAM;

bool backup_export_active(void) { return ex.active && !ex.finished; }

backup_result_t backup_export_begin(uint32_t created_unix, uint8_t hdr[BACKUP_HDR_LEN])
{
  backup_abort();
  if (vault_key() == NULL) return BACKUP_ERR_LOCKED;
  keyrec_t k;
  if (!key_load(&k)) return BACKUP_ERR_NO_KEY;
  uint8_t *h = ex.hdr;
  memcpy(h, HDR_MAGIC, 4);
  h[4] = HDR_VERSION;
  h[5] = KDF_PBKDF2;
  put32(&h[8], k.iters);
  memcpy(&h[12], k.salt, BACKUP_SALT_LEN);
  put32(&h[36], created_unix);
  put16(&h[40], backup_entry_count());
  h[42] = FW_VERSION_MAJOR;
  h[43] = FW_VERSION_MINOR;
  memcpy(ex.key, k.key, sizeof(ex.key));
  crypto_wipe(&k, sizeof(k));
  if (!crypto_random(&h[28], PREFIX_LEN) || !kcv(ex.key, h, &h[AAD_HDR])) {
    backup_abort();
    return BACKUP_ERR_VAULT;
  }
  ex.active = true;
  memcpy(hdr, h, BACKUP_HDR_LEN);
  return BACKUP_OK;
}

static backup_result_t load_next_entry(void)
{
  uint16_t id = next_exportable(ex.cur_id);
  ex.ent_len = ex.ent_off = 0;
  if (id == 0u) {
    ex.end = true;
    return BACKUP_OK;
  }
  uint8_t type = 0;
  uint16_t len = 0;
  vlog_result_t r = vlog_get(id, &type, &ent[5], VLOG_MAX_DATA, &len);
  if (r != VLOG_OK) return r == VLOG_ERR_LOCKED ? BACKUP_ERR_LOCKED : BACKUP_ERR_VAULT;
  put16(&ent[0], id);
  ent[2] = type;
  put16(&ent[3], len);
  ex.ent_len = (uint16_t)(5u + len);
  ex.cur_id = id;
  return BACKUP_OK;
}

backup_result_t backup_export_next(uint32_t index, uint8_t *out, uint16_t *len, bool *last)
{
  if (!ex.active) return BACKUP_ERR_STATE;
  if (vault_key() == NULL) {
    backup_abort();
    return BACKUP_ERR_LOCKED;
  }
  if (ex.next != 0u && index == ex.next - 1u) {          /* the answer got lost: same record again */
    memcpy(out, ex.last, ex.last_len);
    *len = ex.last_len;
    *last = ex.last_final;
    return BACKUP_OK;
  }
  if (ex.finished) return BACKUP_ERR_STATE;
  if (index != ex.next) return BACKUP_ERR_FORMAT;

  uint16_t n = 0;
  backup_result_t r = BACKUP_OK;
  while (n < BACKUP_CHUNK && r == BACKUP_OK) {
    if (ex.ent_off == ex.ent_len) {
      if (ex.end) break;
      r = load_next_entry();
      if (ex.end) break;
    }
    uint16_t c = (uint16_t)(ex.ent_len - ex.ent_off);
    if (c > BACKUP_CHUNK - n) c = (uint16_t)(BACKUP_CHUNK - n);
    memcpy(&chunk[n], &ent[ex.ent_off], c);
    n = (uint16_t)(n + c);
    ex.ent_off = (uint16_t)(ex.ent_off + c);
  }
  if (r == BACKUP_OK && n == BACKUP_CHUNK && ex.ent_off == ex.ent_len && !ex.end && next_exportable(ex.cur_id) == 0u) {
    ex.end = true;                                         /* the stream ends exactly here */
  }
  if (ex.ent_off == ex.ent_len) crypto_wipe(ent, sizeof(ent));
  if (r != BACKUP_OK) {
    crypto_wipe(chunk, sizeof(chunk));
    backup_abort();
    return r;
  }
  bool final = ex.end && ex.ent_off == ex.ent_len;
  uint8_t flags = final ? BACKUP_REC_LAST : 0u;
  uint8_t aad[AAD_LEN], nonce[CRYPTO_GCM_NONCE];
  aad_of(aad, ex.hdr, index, flags, (uint8_t)n);
  nonce_of(&ex.hdr[28], index, nonce);
  ex.last[0] = flags;
  ex.last[1] = (uint8_t)n;
  bool ok = crypto_gcm_encrypt(ex.key, nonce, aad, sizeof(aad), chunk, &ex.last[2], n, &ex.last[2u + n]);
  crypto_wipe(chunk, sizeof(chunk));
  if (!ok) {
    backup_abort();
    return BACKUP_ERR_VAULT;
  }
  ex.last_len = (uint16_t)(2u + n + CRYPTO_GCM_TAG);
  ex.last_final = final;
  ex.finished = final;
  if (final) crypto_wipe(ex.key, sizeof(ex.key));        /* only the cached record may be asked again */
  ex.next++;
  memcpy(out, ex.last, ex.last_len);
  *len = ex.last_len;
  *last = final;
  return BACKUP_OK;
}

/* ------------------------------------------------------------------ */
/* Restore                                                             */

static struct {
  bool active;
  bool key_ok;
  bool key_from_words;
  bool verified;                       /* pass 0 complete */
  bool merge;                          /* add the new entries instead of replacing all */
  uint8_t hdr[BACKUP_HDR_LEN];
  uint32_t iters;
  uint8_t key[CRYPTO_KEY256];
  uint8_t pass;
  uint32_t next;
  bool pass_done;
  /* stream parser */
  uint8_t eh_fill;
  uint8_t eh[5];
  uint16_t need, got;
  uint16_t count;
  uint32_t seen[(VLOG_ID_ENTRY_END + 31u) / 32u];
} rs SECRET_RAM;

bool backup_restore_active(void) { return rs.active && !(rs.pass == 1u && rs.pass_done); }
bool backup_restore_has_key(void) { return rs.active && rs.key_ok; }

backup_result_t backup_restore_begin(const uint8_t *hdr, uint16_t len, backup_info_t *info)
{
  backup_abort();
  kconfirm_restore_reset();                              /* this restore needs its own hold */
  if (vault_key() == NULL) return BACKUP_ERR_LOCKED;
  if ((len != BACKUP_HDR_LEN && len != BACKUP_HDR_LEN + 1u) || memcmp(hdr, HDR_MAGIC, 4) != 0 ||
      hdr[4] != HDR_VERSION || hdr[5] != KDF_PBKDF2) {
    return BACKUP_ERR_FORMAT;
  }
  uint8_t opt = len > BACKUP_HDR_LEN ? hdr[BACKUP_HDR_LEN] : 0u;
  if ((opt & ~BACKUP_RESTORE_MERGE) != 0u) return BACKUP_ERR_FORMAT;
  uint32_t it = get32(&hdr[8]);
  if (it < ITER_MIN || it > ITER_MAX) return BACKUP_ERR_FORMAT;
  memcpy(rs.hdr, hdr, BACKUP_HDR_LEN);
  rs.iters = it;
  rs.merge = (opt & BACKUP_RESTORE_MERGE) != 0u;
  rs.active = true;
  if (info) {
    info->iterations = it;
    info->created = get32(&hdr[36]);
    info->entries = get16(&hdr[40]);
    info->fw_major = hdr[42];
    info->fw_minor = hdr[43];
    info->merge = rs.merge ? 1u : 0u;
  }
  return BACKUP_OK;
}

static bool key_matches(const uint8_t key[CRYPTO_KEY256])
{
  uint8_t t[CRYPTO_GCM_TAG];
  bool ok = kcv(key, rs.hdr, t) && crypto_equal(t, &rs.hdr[AAD_HDR], CRYPTO_GCM_TAG);
  crypto_wipe(t, sizeof(t));
  return ok;
}

bool backup_restore_use_stored_key(void)
{
  if (!rs.active) return false;
  keyrec_t k;
  bool ok = key_load(&k) && k.iters == rs.iters && memcmp(k.salt, &rs.hdr[12], BACKUP_SALT_LEN) == 0 &&
            key_matches(k.key);
  if (ok) {
    memcpy(rs.key, k.key, sizeof(rs.key));
    rs.key_ok = true;
    rs.key_from_words = false;
  }
  crypto_wipe(&k, sizeof(k));
  return ok;
}

bool backup_restore_kdf_start(const uint16_t idx[BACKUP_WORDS])
{
  return rs.active && kdf_start(idx, &rs.hdr[12], rs.iters);
}

bool backup_restore_check_key(void)
{
  uint8_t k[CRYPTO_KEY256];
  bool ok = rs.active && kdf_take(k) && key_matches(k);
  if (ok) {
    memcpy(rs.key, k, sizeof(rs.key));
    rs.key_ok = true;
    rs.key_from_words = true;
  }
  crypto_wipe(k, sizeof(k));
  return ok;
}

static void parser_reset(void)
{
  rs.eh_fill = 0;
  rs.need = rs.got = 0;
  rs.count = 0;
  memset(rs.seen, 0, sizeof(rs.seen));
  crypto_wipe(ent, sizeof(ent));
}

/* Merge: an entry here with the same type and contents as ent[0 .. need) (lengths from the index first,
 * only those of the same length are decrypted). */
static bool has_twin(uint8_t type)
{
  bool found = false;
  for (uint16_t id = vlog_next(0); id != 0u && !found; id = vlog_next(id)) {
    uint8_t t = 0;
    uint16_t n = 0;
    if (id >= VLOG_ID_ENTRY_END || !vlog_exists(id, &t, &n) || t != type || n != rs.need) continue;
    if (vlog_get(id, &t, twin, sizeof(twin), &n) == VLOG_OK && n == rs.need) found = crypto_equal(twin, ent, n);
  }
  crypto_wipe(twin, sizeof(twin));
  return found;
}

/* Merge: add ent as a new entry unless an identical one is here. */
static backup_result_t merge_entry(uint8_t type)
{
  if (has_twin(type)) return BACKUP_OK;
  uint16_t id = vlog_new_id();
  if (id == 0u) return BACKUP_ERR_VAULT;
  vlog_result_t r = vlog_put(id, type, ent, rs.need);
  if (r != VLOG_OK) return r == VLOG_ERR_LOCKED ? BACKUP_ERR_LOCKED : BACKUP_ERR_VAULT;
  rs.count++;
  return BACKUP_OK;
}

/* One complete entry in ent[0 .. need). */
static backup_result_t entry_done(void)
{
  uint16_t id = get16(&rs.eh[0]);
  uint8_t type = rs.eh[2];
  if (!tlv_ok(ent, rs.need)) return BACKUP_ERR_FORMAT;
  if (type == ENTRY_KEY) {             /* keys are only made on the device, never imported */
    crypto_wipe(ent, rs.need);         /* (older backups may hold one: skipped, not counted) */
    return BACKUP_OK;
  }
  if (rs.merge && rs.pass == 1u) {
    backup_result_t m = merge_entry(type);
    crypto_wipe(ent, rs.need);
    return m;
  }
  rs.count++;
  if (rs.pass == 1u) {
    vlog_result_t r = vlog_txn_put(id, type, ent, rs.need);   /* counts only after the commit */
    if (r != VLOG_OK) return r == VLOG_ERR_LOCKED ? BACKUP_ERR_LOCKED : BACKUP_ERR_VAULT;
  }
  crypto_wipe(ent, rs.need);
  return BACKUP_OK;
}

static backup_result_t feed(const uint8_t *p, uint16_t n)
{
  uint16_t i = 0;
  while (i < n) {
    if (rs.eh_fill < 5u) {
      rs.eh[rs.eh_fill++] = p[i++];
      if (rs.eh_fill < 5u) continue;
      uint16_t id = get16(&rs.eh[0]);
      uint8_t type = rs.eh[2];
      rs.need = get16(&rs.eh[3]);
      rs.got = 0;
      if (id == 0u || id >= VLOG_ID_ENTRY_END || type == 0u || type > ENTRY_CARD || rs.need > VLOG_MAX_DATA ||
          (rs.seen[id / 32u] & (1uL << (id % 32u)))) {
        return BACKUP_ERR_FORMAT;
      }
      rs.seen[id / 32u] |= 1uL << (id % 32u);
    } else {
      uint16_t c = (uint16_t)(rs.need - rs.got);
      if (c > n - i) c = (uint16_t)(n - i);
      memcpy(&ent[rs.got], &p[i], c);
      rs.got = (uint16_t)(rs.got + c);
      i = (uint16_t)(i + c);
    }
    if (rs.eh_fill == 5u && rs.got == rs.need) {
      backup_result_t r = entry_done();
      if (r != BACKUP_OK) return r;
      rs.eh_fill = 0;
    }
  }
  return BACKUP_OK;
}

backup_result_t backup_restore_record(uint8_t pass, uint32_t index, const uint8_t *rec, uint16_t len,
                                      bool *done, uint16_t *count)
{
  *done = false;
  *count = rs.count;
  if (!rs.active || !rs.key_ok || pass > 1u) return BACKUP_ERR_STATE;
  /* records from the application only after the owner held B4 on "RESTORE ALL?" (kconfirm.h) */
  if (kernel_serving((const void *)backup_restore_record) && !kconfirm_restore_ok(rs.merge ? 1u : 0u)) {
    return BACKUP_ERR_STATE;
  }
  if (vault_key() == NULL) {
    backup_abort();
    return BACKUP_ERR_LOCKED;
  }
  if (pass == 1u && !rs.verified) return BACKUP_ERR_STATE;
  if (pass < rs.pass) return BACKUP_ERR_STATE;
  if (pass != rs.pass || (pass == 0u && index == 0u)) {  /* start (or restart) a pass */
    rs.pass = pass;
    rs.next = 0;
    rs.pass_done = false;
    parser_reset();
  }
  if (rs.next != 0u && index == rs.next - 1u) {          /* the answer got lost: already done */
    *done = rs.pass_done;
    return BACKUP_OK;
  }
  if (rs.pass_done || index != rs.next) return BACKUP_ERR_FORMAT;
  if (len < 2u + CRYPTO_GCM_TAG) return BACKUP_ERR_FORMAT;
  uint8_t flags = rec[0], n = rec[1];
  if ((flags & ~BACKUP_REC_LAST) != 0u || n > BACKUP_CHUNK || len != 2u + n + CRYPTO_GCM_TAG) {
    return BACKUP_ERR_FORMAT;
  }

  uint8_t aad[AAD_LEN], nonce[CRYPTO_GCM_NONCE];
  aad_of(aad, rs.hdr, index, flags, n);
  nonce_of(&rs.hdr[28], index, nonce);
  if (!crypto_gcm_decrypt(rs.key, nonce, aad, sizeof(aad), &rec[2], chunk, n, &rec[2u + n])) {
    return BACKUP_ERR_AUTH;
  }
  backup_result_t r = BACKUP_OK;
  if (pass == 1u && index == 0u && !rs.merge && vlog_txn_begin() != VLOG_OK) r = BACKUP_ERR_VAULT;
  if (r == BACKUP_OK) r = feed(chunk, n);
  crypto_wipe(chunk, sizeof(chunk));
  if (r == BACKUP_OK && (flags & BACKUP_REC_LAST)) {
    if (rs.eh_fill != 0u) {
      r = BACKUP_ERR_FORMAT;                              /* the stream stops inside an entry */
    } else {
      rs.pass_done = true;
      if (pass == 0u) rs.verified = true;
      if (pass == 1u && !rs.merge && vlog_txn_commit() != VLOG_OK) {   /* one record switches to the new entries */
        r = BACKUP_ERR_VAULT;
      } else if (pass == 1u && rs.key_from_words && !rs.merge) {   /* this device now uses the backup's words */
        keyrec_t k;
        k.iters = rs.iters;
        memcpy(k.salt, &rs.hdr[12], BACKUP_SALT_LEN);
        memcpy(k.key, rs.key, sizeof(k.key));
        r = key_save(&k);
        crypto_wipe(&k, sizeof(k));
      }
    }
  }
  if (r != BACKUP_OK) {
    parser_reset();
    rs.pass_done = false;
    if (pass == 1u && !rs.merge) vlog_txn_abort();       /* the old entries stay as they were */
    return r;
  }
  rs.next++;
  if (pass == 1u && rs.pass_done) crypto_wipe(rs.key, sizeof(rs.key));   /* finished */
  *done = rs.pass_done;
  *count = rs.count;
  return BACKUP_OK;
}

/* ------------------------------------------------------------------ */

void backup_abort(void)
{
  vlog_txn_abort();                                      /* an unfinished restore changes nothing */
  backup_kdf_abort();
  crypto_wipe(&setup, sizeof(setup));
  crypto_wipe(&ex, sizeof(ex));
  crypto_wipe(&rs, sizeof(rs));
  crypto_wipe(ent, sizeof(ent));
  crypto_wipe(chunk, sizeof(chunk));
  crypto_wipe(twin, sizeof(twin));
}

const char *backup_result_name(backup_result_t r)
{
  static const char *const n[] = { "ok", "no backup words", "vault locked", "bad format", "wrong key or damaged",
                                   "wrong step", "vault error" };
  return (unsigned)r < sizeof(n) / sizeof(n[0]) ? n[r] : "?";
}
