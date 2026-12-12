/* Host tests of the encrypted record log (vlog.c) with a RAM flash bank and
 * a fake cipher: index rebuild, garbage collection and the restore
 * transaction (staged records + one commit record), including power cuts
 * (a write that stops part-way, then a fresh scan as after a reset).
 * All data is synthetic. */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "nvm.h"
#include "vault.h"
#include "vlog.h"
#include "entries.h"

static int failures, checks;

uint32_t fake_rtc_now;                 /* stub_vault/rtc_clock.h: 0 = clock not set */

extern bool kernel_stub_serving;   /* stub_vault/kernel.h, kconfirm.h */
extern bool kconfirm_stub_deny;
#define CHECK(cond, msg) do { checks++; if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); failures++; } } while (0)

/* ---- fake flash (bank 2) ----------------------------------------------- */

static uint8_t flash[NVM_SIZE];
static jmp_buf cut_env;
static long cut_budget = -1;         /* bytes the flash still accepts before the power fails; -1 = no cut */

nvm_status_t nvm_erase_page(uint32_t page)
{
  if (page >= NVM_PAGES) return NVM_ERR_RANGE;
  memset(flash + page * NVM_PAGE_SIZE, 0xFF, NVM_PAGE_SIZE);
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
  if (!nvm_is_erased(offset, len)) return NVM_ERR_NOT_ERASED;
  if (cut_budget >= 0 && (long)len > cut_budget) {          /* power fails inside this write */
    size_t part = (size_t)cut_budget / NVM_UNIT * NVM_UNIT;
    memcpy(flash + offset, data, part);
    cut_budget = -1;
    longjmp(cut_env, 1);
  }
  if (cut_budget >= 0) cut_budget -= (long)len;
  memcpy(flash + offset, data, len);
  return NVM_OK;
}

nvm_status_t nvm_read(uint32_t offset, void *buf, size_t len)
{
  if (offset > NVM_SIZE || len > NVM_SIZE - offset) return NVM_ERR_RANGE;
  memcpy(buf, flash + offset, len);
  return NVM_OK;
}

/* ---- fake crypto and vault key ---------------------------------------- */

static uint8_t key[CRYPTO_KEY256];
static bool unlocked;
static uint32_t rnd;

const uint8_t *vault_key(void) { return unlocked ? key : NULL; }

bool crypto_random(void *buf, size_t len)
{
  uint8_t *p = buf;
  for (size_t i = 0; i < len; i++) p[i] = (uint8_t)(rnd++ * 37u);
  return true;
}
bool crypto_equal(const void *a, const void *b, size_t len) { return memcmp(a, b, len) == 0; }

void crypto_wipe(void *p, size_t len) { memset(p, 0, len); }

static void fake_tag(const uint8_t *k, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                     size_t len, uint8_t tag[CRYPTO_GCM_TAG])
{
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < CRYPTO_KEY256; i++) h = (h ^ k[i]) * 16777619u;
  for (size_t i = 0; i < CRYPTO_GCM_NONCE; i++) h = (h ^ nonce[i]) * 16777619u;
  for (size_t i = 0; i < aad_len; i++) h = (h ^ aad[i]) * 16777619u;
  for (size_t i = 0; i < len; i++) h = (h ^ ct[i]) * 16777619u;
  for (size_t i = 0; i < CRYPTO_GCM_TAG; i++) tag[i] = (uint8_t)(h >> (8u * (i % 4u))) ^ (uint8_t)i;
}

bool crypto_gcm_encrypt(const uint8_t k[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE], const void *aad,
                        size_t aad_len, const void *in, void *out, size_t len, uint8_t tag[CRYPTO_GCM_TAG])
{
  const uint8_t *i8 = in;
  uint8_t *o8 = out;
  for (size_t i = 0; i < len; i++) o8[i] = i8[i] ^ k[i % CRYPTO_KEY256] ^ nonce[i % CRYPTO_GCM_NONCE];
  fake_tag(k, nonce, aad, aad_len, o8, len, tag);
  return true;
}

bool crypto_gcm_decrypt(const uint8_t k[CRYPTO_KEY256], const uint8_t nonce[CRYPTO_GCM_NONCE], const void *aad,
                        size_t aad_len, const void *in, void *out, size_t len, const uint8_t tag[CRYPTO_GCM_TAG])
{
  uint8_t t[CRYPTO_GCM_TAG];
  fake_tag(k, nonce, aad, aad_len, in, len, t);
  if (memcmp(t, tag, sizeof(t)) != 0) return false;
  const uint8_t *i8 = in;
  uint8_t *o8 = out;
  for (size_t i = 0; i < len; i++) o8[i] = i8[i] ^ k[i % CRYPTO_KEY256] ^ nonce[i % CRYPTO_GCM_NONCE];
  return true;
}

/* ---- helpers ------------------------------------------------------------- */

static uint8_t data[VLOG_MAX_DATA], back[VLOG_MAX_DATA];

/* Content of entry id in "generation" gen (old vault, backup, ...). */
static uint16_t make(uint16_t id, uint8_t gen, uint16_t len)
{
  for (uint16_t i = 0; i < len; i++) data[i] = (uint8_t)(id * 7u + gen * 31u + i);
  return len;
}

static bool holds(uint16_t id, uint8_t gen, uint16_t len)
{
  uint16_t got = 0;
  uint8_t type = 0;
  make(id, gen, len);
  return vlog_get(id, &type, back, sizeof(back), &got) == VLOG_OK && got == len && type == 1u &&
         memcmp(back, data, len) == 0;
}

/* Exactly these entry ids exist (list ends with 0). */
static bool ids_are(const uint16_t *want)
{
  uint16_t id = 0;
  for (const uint16_t *w = want; *w != 0u; w++) {
    id = vlog_next(id);
    if (id != *w) return false;
  }
  return vlog_next(id) == 0u;
}

static void reboot(void)
{
  vlog_scan();
  unlocked = true;
}

static void wipe_all(void)
{
  for (uint32_t p = 0; p < NVM_PAGES; p++) nvm_erase_page(p);
  vlog_reset();
}

/* ---- tests ---------------------------------------------------------------- */

int main(void)
{
  uint16_t got = 0;
  for (size_t i = 0; i < sizeof(key); i++) key[i] = (uint8_t)(0xA0u + i);
  wipe_all();
  unlocked = true;

  /* Old vault: entries 1..4 (generation 1), the system record and an audit record. */
  for (uint16_t id = 1; id <= 4; id++) CHECK(vlog_put(id, 1, data, make(id, 1, 100)) == VLOG_OK, "old put");
  CHECK(vlog_sys_put(data, make(9, 9, 40)) == VLOG_OK, "system record");
  CHECK(vlog_dev_put(VLOG_ID_PAIR, data, make(5, 9, 90)) == VLOG_OK, "pair record (device record 513)");
  CHECK(vlog_dev_put(VLOG_ID_ENTRY_END, data, 4) != VLOG_OK, "device records: 511 / 513 only");
  CHECK(vlog_audit_put(VLOG_ID_ENTRY_END, 2, data, make(8, 8, 30)) == VLOG_OK, "audit record");
  reboot();
  static const uint16_t old_set[] = { 1, 2, 3, 4, 0 };
  CHECK(ids_are(old_set) && holds(3, 1, 100), "old vault after reboot");

  /* 1. Restore cut before its commit: the staged records do not count, now or after a reset. */
  CHECK(vlog_txn_begin() == VLOG_OK, "begin");
  CHECK(vlog_txn_put(1, 1, data, make(1, 2, 120)) == VLOG_OK, "stage 1");
  CHECK(vlog_txn_put(6, 1, data, make(6, 2, 120)) == VLOG_OK, "stage 6");
  CHECK(vlog_txn_put(6, 1, data, make(6, 2, 120)) != VLOG_OK, "an id is staged once");
  CHECK(ids_are(old_set) && holds(1, 1, 100), "during the restore the old entries are visible");
  reboot();                                                    /* power cut */
  CHECK(!vlog_txn_active(), "a reset forgets the transaction");
  CHECK(ids_are(old_set) && holds(1, 1, 100), "cut before commit: old vault intact");

  /* 2. Commit write torn by a power cut: still the old vault. */
  CHECK(vlog_txn_begin() == VLOG_OK, "begin 2");
  CHECK(vlog_txn_put(2, 1, data, make(2, 3, 80)) == VLOG_OK, "stage 2");
  cut_budget = 16;                                             /* only the first unit of the commit lands */
  if (setjmp(cut_env) == 0) {
    (void)vlog_txn_commit();
    CHECK(0, "the commit write should have been cut");
  }
  reboot();
  vlog_stats_t st;
  vlog_get_stats(&st);
  CHECK(ids_are(old_set) && holds(2, 1, 100) && st.txn_seq == 0u, "torn commit: old vault intact");

  /* 3. Test hook: the commit stops before writing, restore reports an error, nothing changes. */
  CHECK(vlog_txn_begin() == VLOG_OK, "begin 3");
  CHECK(vlog_txn_put(5, 1, data, make(5, 4, 60)) == VLOG_OK, "stage 5");
  vlog_txn_test_cut(true);
  CHECK(vlog_txn_commit() != VLOG_OK && vlog_txn_active(), "cut hook: commit fails, transaction still open");
  vlog_txn_test_cut(false);
  vlog_txn_abort();
  CHECK(!vlog_txn_active() && ids_are(old_set), "abort: old vault");

  /* 4. A committed restore replaces every entry at once; audit and system records stay. */
  CHECK(vlog_txn_begin() == VLOG_OK, "begin 4");
  CHECK(vlog_txn_put(2, 1, data, make(2, 5, 200)) == VLOG_OK, "stage 2");
  CHECK(vlog_txn_put(7, 1, data, make(7, 5, 200)) == VLOG_OK, "stage 7");
  CHECK(vlog_txn_put(9, 1, data, make(9, 5, 200)) == VLOG_OK, "stage 9");
  CHECK(vlog_txn_commit() == VLOG_OK && !vlog_txn_active(), "commit");
  static const uint16_t new_set[] = { 2, 7, 9, 0 };
  CHECK(ids_are(new_set) && holds(2, 5, 200) && holds(9, 5, 200), "committed: new set");
  CHECK(vlog_sys_exists(), "committed: system record kept");
  make(5, 9, 90);
  CHECK(vlog_dev_exists(VLOG_ID_PAIR) && vlog_dev_get(VLOG_ID_PAIR, back, sizeof(back), &got) == VLOG_OK &&
        got == 90u && memcmp(back, data, 90) == 0, "committed: pair record kept");
  CHECK(vlog_audit_get(VLOG_ID_ENTRY_END, NULL, back, sizeof(back), &got) == VLOG_OK && got == 30u,
        "committed: audit record kept");
  reboot();
  CHECK(ids_are(new_set) && holds(7, 5, 200), "committed: new set after reboot");
  CHECK(vlog_new_id() == 1u, "freed ids are reused");

  /* 5. Writes after the commit count; a later restore cut short changes nothing. */
  CHECK(vlog_put(1, 1, data, make(1, 6, 50)) == VLOG_OK, "put after commit");
  CHECK(vlog_delete(7) == VLOG_OK, "delete after commit");
  CHECK(vlog_txn_begin() == VLOG_OK, "begin 5");
  CHECK(vlog_txn_put(3, 1, data, make(3, 7, 50)) == VLOG_OK, "stage 3");
  reboot();
  static const uint16_t after_set[] = { 1, 2, 9, 0 };
  CHECK(ids_are(after_set) && holds(1, 6, 50) && holds(2, 5, 200), "writes after commit kept, cut restore ignored");

  /* 6. An empty backup: commit with nothing staged removes every entry (earlier staged records stay out). */
  CHECK(vlog_txn_begin() == VLOG_OK && vlog_txn_commit() == VLOG_OK, "empty restore");
  CHECK(vlog_next(0) == 0u, "empty restore: no entries");
  reboot();
  CHECK(vlog_next(0) == 0u && vlog_sys_exists(), "empty restore after reboot");
  make(5, 9, 90);
  CHECK(vlog_dev_get(VLOG_ID_PAIR, back, sizeof(back), &got) == VLOG_OK && got == 90u && memcmp(back, data, 90) == 0,
        "empty restore: pair record kept, same content");
  CHECK(vlog_dev_delete(VLOG_ID_PAIR) == VLOG_OK && !vlog_dev_exists(VLOG_ID_PAIR), "pair record forgotten");
  reboot();
  CHECK(!vlog_dev_exists(VLOG_ID_PAIR) && vlog_sys_exists(), "forgotten pair record stays gone after reboot");

  /* 7. Garbage collection while a large restore is staged, and many rounds after it. */
  wipe_all();
  unlocked = true;
  for (uint16_t id = 1; id <= 40; id++) CHECK(vlog_put(id, 1, data, make(id, 1, 3000)) == VLOG_OK, "big old put");
  CHECK(vlog_txn_begin() == VLOG_OK, "begin 7");
  vlog_result_t r = VLOG_OK;
  /* Staged records share pages with audit records that go stale at once, so GC picks pages holding
   * staged records as victims and must move them. */
  for (uint16_t id = 1; id <= 60 && r == VLOG_OK; id++) {
    r = vlog_txn_put(id, 1, data, make(id, 2, 3000));
    for (int i = 0; i < 4 && r == VLOG_OK; i++) {
      r = vlog_audit_put((uint16_t)(VLOG_ID_ENTRY_END + i), 2, data, make(1, 9, 3000));
    }
  }
  CHECK(r == VLOG_OK, "60 staged big records (old 40 still live)");
  for (int i = 0; i < 300 && r == VLOG_OK; i++) {           /* more churn with staging open */
    r = vlog_audit_put((uint16_t)(VLOG_ID_ENTRY_END + i % 8), 2, data, make(1, 9, 3000));
  }
  vlog_get_stats(&st);
  CHECK(r == VLOG_OK && st.gc_runs > 0u, "GC ran during the open transaction");
  CHECK(holds(40, 1, 3000) && vlog_next(40) == 0u, "old set still visible");
  CHECK(vlog_txn_commit() == VLOG_OK, "commit 7");
  bool all = true;
  for (uint16_t id = 1; id <= 60; id++) all = all && holds(id, 2, 3000);
  CHECK(all && vlog_next(60) == 0u, "all 60 staged records survived GC and count");
  for (int i = 0; i < 400 && r == VLOG_OK; i++) {
    r = vlog_audit_put((uint16_t)(VLOG_ID_ENTRY_END + i % 8), 2, data, make(1, 9, 3000));
  }
  CHECK(r == VLOG_OK, "churn after commit");
  reboot();
  all = true;
  for (uint16_t id = 1; id <= 60; id++) all = all && holds(id, 2, 3000);
  vlog_get_stats(&st);
  CHECK(all && vlog_next(60) == 0u && st.txn_seq != 0u, "after GC rounds and reboot: commit kept, set intact");

  /* 8. Not enough room for old + new: the restore fails, the old vault stays. */
  wipe_all();
  unlocked = true;
  for (uint16_t id = 1; id <= 100 && r == VLOG_OK; id++) r = vlog_put(id, 1, data, make(id, 1, 3900));
  CHECK(r == VLOG_OK, "fill 100 big entries");
  CHECK(vlog_txn_begin() == VLOG_OK, "begin 8");
  for (uint16_t id = 1; id <= 100 && r == VLOG_OK; id++) r = vlog_txn_put(id, 1, data, make(id, 2, 3900));
  CHECK(r == VLOG_ERR_FULL, "no room for both sets: full");
  vlog_txn_abort();
  all = true;
  for (uint16_t id = 1; id <= 100; id++) all = all && holds(id, 1, 3900);
  CHECK(all, "failed restore: old vault intact");
  reboot();
  all = true;
  for (uint16_t id = 1; id <= 100; id++) all = all && holds(id, 1, 3900);
  CHECK(all, "failed restore: old vault intact after reboot");

  /* 10. vlog_newest: the slot written last, by sequence number, also after GC and a reboot (audit ring). */
  wipe_all();
  unlocked = true;
  CHECK(vlog_newest(VLOG_ID_ENTRY_END, 64) == 0u, "newest: empty range");
  r = VLOG_OK;
  for (int i = 0; i < 700 && r == VLOG_OK; i++) {           /* 700 ring writes over 64 slots, GC rounds */
    r = vlog_audit_put((uint16_t)(VLOG_ID_ENTRY_END + i % 64), 2, data, make(1, 9, 1500));
  }
  vlog_get_stats(&st);
  CHECK(r == VLOG_OK && st.gc_runs > 0u, "newest: ring writes with GC");
  CHECK(vlog_newest(VLOG_ID_ENTRY_END, 64) == VLOG_ID_ENTRY_END + 699 % 64, "newest: the last slot written");
  reboot();
  CHECK(vlog_newest(VLOG_ID_ENTRY_END, 64) == VLOG_ID_ENTRY_END + 699 % 64, "newest: same after reboot");
  for (uint16_t id = 1; id <= 5; id++) CHECK(vlog_put(id, 1, data, make(id, 3, 50)) == VLOG_OK, "newest: entries");
  CHECK(vlog_newest(1, 5) == 5u, "newest: entry 5");
  CHECK(vlog_delete(5) == VLOG_OK && vlog_newest(1, 5) == 4u, "newest: a deleted one is skipped");
  {
    vlog_stats_t a, b;
    vlog_get_stats(&a);
    CHECK(vlog_audit_put(VLOG_ID_ENTRY_END, 2, data, make(1, 9, 40)) == VLOG_OK, "entry_gen: audit write");
    CHECK(vlog_sys_put(data, make(9, 9, 40)) == VLOG_OK, "entry_gen: system write");
    vlog_get_stats(&b);
    CHECK(b.entry_gen == a.entry_gen && b.seq != a.seq, "entry_gen: audit / system writes leave it");
    CHECK(vlog_put(2, 1, data, make(2, 4, 50)) == VLOG_OK, "entry_gen: entry change");
    vlog_get_stats(&b);
    CHECK(b.entry_gen != a.entry_gen, "entry_gen: an entry change moves it");
  }

  /* 9. Locked: no transaction. */
  unlocked = false;
  CHECK(vlog_txn_begin() == VLOG_ERR_LOCKED, "locked: no begin");

  /* entry_fields: several fields with one decryption, absent / too long ones give len 0 */
  unlocked = true;
  {
    const entry_field_desc_t fd[] = { { FIELD_TITLE, 7, "Example" }, { FIELD_URL, 19, "https://example.org" },
                                      { FIELD_PASSWORD, 6, "s3cret" } };
    uint16_t eid = 0;
    CHECK(entry_write(&eid, ENTRY_PASSWORD, fd, 3) == VLOG_OK && eid != 0u, "entry_fields: write");
    char url[32], title[4], user[8];
    entry_want_t w[3] = { { FIELD_URL, url, sizeof(url), 9, false }, { FIELD_TITLE, title, sizeof(title), 9, false },
                          { FIELD_USER, user, sizeof(user), 9, false } };
    CHECK(entry_fields(eid, w, 3) == VLOG_OK, "entry_fields: read");
    CHECK(w[0].len == 19u && memcmp(url, "https://example.org", 19) == 0, "entry_fields: url");
    CHECK(w[1].len == 0u, "entry_fields: a field longer than max gives 0");
    CHECK(w[2].len == 0u, "entry_fields: an absent field gives 0");
    title[0] = 0;
    w[1].out = url;
    w[1].max = sizeof(url);
    CHECK(entry_fields(eid, &w[1], 1) == VLOG_OK && w[1].len == 7u && memcmp(url, "Example", 7) == 0, "entry_fields: title");
    w[1].out = title;
    w[1].max = sizeof(title);
    w[1].cut = true;
    CHECK(entry_fields(eid, &w[1], 1) == VLOG_OK && w[1].len == 4u && memcmp(title, "Exam", 4) == 0, "entry_fields: cut");
    CHECK(entry_fields(eid + 1u, w, 1) == VLOG_ERR_NOT_FOUND && w[0].len == 0u, "entry_fields: missing entry");

    /* FIELD_CHANGED: no clock, no stamp; a new password stamps it; the same password, another field or a
     * removal keeps it; a given FIELD_CHANGED wins; a changed password with the clock gone drops it */
    uint32_t t = 0;
    CHECK(!entry_changed(eid, &t), "changed: none without a clock");
    fake_rtc_now = 1800000000u;
    uint16_t e2 = 0;
    CHECK(entry_write(&e2, ENTRY_PASSWORD, fd, 3) == VLOG_OK, "changed: write with a clock");
    CHECK(entry_changed(e2, &t) && t == 1800000000u, "changed: stamped on write");
    fake_rtc_now = 1800086400u;
    const entry_field_desc_t same[] = { { FIELD_PASSWORD, 6, "s3cret" } };
    CHECK(entry_update(&e2, 0, same, 1) == VLOG_OK && entry_changed(e2, &t) && t == 1800000000u,
          "changed: the same password keeps the date");
    const entry_field_desc_t user1[] = { { FIELD_USER, 3, "bob" } };
    CHECK(entry_update(&e2, 0, user1, 1) == VLOG_OK && entry_changed(e2, &t) && t == 1800000000u,
          "changed: another field keeps the date");
    const entry_field_desc_t pw2[] = { { FIELD_PASSWORD, 7, "n3w-one" } };
    CHECK(entry_update(&e2, 0, pw2, 1) == VLOG_OK && entry_changed(e2, &t) && t == 1800086400u,
          "changed: a new password stamps now");
    const uint8_t given[4] = { 0x00, 0x2F, 0x68, 0x59 };         /* 1500000000 */
    const entry_field_desc_t pw3[] = { { FIELD_PASSWORD, 5, "third" }, { FIELD_CHANGED, 4, given } };
    CHECK(entry_update(&e2, 0, pw3, 2) == VLOG_OK && entry_changed(e2, &t) && t == 1500000000u,
          "changed: a given date wins (restore)");
    fake_rtc_now = 0;
    const entry_field_desc_t pw4[] = { { FIELD_PASSWORD, 6, "fourth" } };
    CHECK(entry_update(&e2, 0, pw4, 1) == VLOG_OK && !entry_changed(e2, &t), "changed: no clock drops a stale date");
    char pwb[16];
    uint16_t pl = 0;
    CHECK(entry_field(e2, FIELD_PASSWORD, pwb, sizeof(pwb), &pl) == VLOG_OK && pl == 6u && memcmp(pwb, "fourth", 6) == 0,
          "changed: the password itself is stored");
    fake_rtc_now = 1800000000u;
    CHECK(entry_update(&e2, 0, pw2, 1) == VLOG_OK && entry_changed(e2, &t), "changed: stamped again");
    const entry_field_desc_t nopw[] = { { FIELD_PASSWORD, 0, NULL } };
    pl = 99;
    CHECK(entry_update(&e2, 0, nopw, 1) == VLOG_OK && !entry_changed(e2, &t) &&
          entry_field(e2, FIELD_PASSWORD, pwb, sizeof(pwb), &pl) == VLOG_OK && pl == 0u,
          "changed: a removed password takes its date along");
    /* a record with no room left for the 7 date bytes is saved without the date (not refused) */
    static char big[VLOG_MAX_DATA];
    memset(big, 'n', sizeof(big));
    uint16_t note_len = (uint16_t)(VLOG_MAX_DATA - 7u - 12u - 3u - 3u);   /* 3997 bytes in all */
    const entry_field_desc_t full[] = { { FIELD_TITLE, 4, "Full" }, { FIELD_PASSWORD, 9, "p4ss-full" },
                                        { FIELD_NOTES, note_len, big } };
    uint16_t e3 = 0;
    CHECK(entry_write(&e3, ENTRY_PASSWORD, full, 3) == VLOG_OK && !entry_changed(e3, &t),
          "changed: a full record is written without the date");
    const entry_field_desc_t fullpw[] = { { FIELD_PASSWORD, 9, "p4ss-new!" } };
    pl = 0;
    CHECK(entry_update(&e3, 0, fullpw, 1) == VLOG_OK && !entry_changed(e3, &t) &&
          entry_field(e3, FIELD_PASSWORD, pwb, sizeof(pwb), &pl) == VLOG_OK && pl == 9u && memcmp(pwb, "p4ss-new!", 9) == 0,
          "changed: a new password in a full record is saved without the date");

    /* long notes: the notes of the entry made last grow piece by piece; the other fields stay; an older
     * entry needs the owner's hold when the application asks; a key record never; at most ENTRY_NOTES_MAX */
    const entry_field_desc_t ln[] = { { FIELD_TITLE, 7, "ssh key" }, { FIELD_USER, 5, "alice" },
                                      { FIELD_NOTES, 4, "abcd" } };
    uint16_t e4 = 0;
    CHECK(entry_write(&e4, ENTRY_NOTE, ln, 3) == VLOG_OK, "append: base entry");
    kernel_stub_serving = true;
    kconfirm_stub_deny = true;
    static char piece[250];
    for (unsigned k = 0; k < sizeof(piece); k++) piece[k] = (char)('A' + k % 26u);
    vlog_result_t ar = VLOG_OK;
    for (int k = 0; k < 10 && ar == VLOG_OK; k++) ar = entry_append(e4, FIELD_NOTES, piece, sizeof(piece));
    CHECK(ar == VLOG_OK, "append: ten pieces to the fresh entry without a hold");
    static char back[ENTRY_NOTES_MAX + 8];
    uint16_t bl = 0;
    CHECK(entry_field(e4, FIELD_NOTES, back, sizeof(back), &bl) == VLOG_OK && bl == 2504u &&
          memcmp(back, "abcd", 4) == 0 && memcmp(back + 4, piece, 250) == 0 && memcmp(back + 2254, piece, 250) == 0,
          "append: the notes are the pieces in order");
    char ub[8];
    uint16_t ul = 0;
    CHECK(entry_field(e4, FIELD_USER, ub, sizeof(ub), &ul) == VLOG_OK && ul == 5u && memcmp(ub, "alice", 5) == 0,
          "append: the other fields stay");
    CHECK(entry_append(e4, FIELD_PASSWORD, piece, 10) == VLOG_ERR_NOT_FOUND, "append: notes only");
    CHECK(entry_append(eid, FIELD_NOTES, piece, 10) == VLOG_ERR_LOCKED, "append: an older entry needs a hold");
    for (int k = 0; k < 10 && ar == VLOG_OK; k++) ar = entry_append(e4, FIELD_NOTES, piece, sizeof(piece));
    CHECK(ar == VLOG_ERR_TOO_BIG, "append: stops at ENTRY_NOTES_MAX");
    CHECK(entry_field(e4, FIELD_NOTES, back, sizeof(back), &bl) == VLOG_OK && bl <= ENTRY_NOTES_MAX && bl > 3300u,
          "append: the refused piece changed nothing");
    const entry_field_desc_t t2[] = { { FIELD_TITLE, 4, "ssh2" } };
    kconfirm_stub_deny = false;
    CHECK(entry_update(&e4, 0, t2, 1) == VLOG_OK, "append: changed with a hold");
    kconfirm_stub_deny = true;
    CHECK(entry_append(e4, FIELD_NOTES, piece, 1) == VLOG_ERR_LOCKED, "append: a changed entry is no longer fresh");
    kconfirm_stub_deny = false;
    CHECK(entry_append(eid, FIELD_NOTES, piece, 3) == VLOG_OK, "append: an older entry with a hold");
    kernel_stub_serving = false;
    unlocked = false;
  }
  printf("test_vlog: %d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
