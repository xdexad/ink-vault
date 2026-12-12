/* Encrypted record log, see vlog.h. */
#include "vlog.h"

#include <string.h>

#include "crc32.h"
#include "crypto.h"
#include "nvm.h"
#include "kconfirm.h"
#include "kernel.h"
#include "vault.h"

#define FIRST_PAGE    2u
#define LAST_PAGE     (NVM_PAGES - 1u)
#define NPAGES        (LAST_PAGE - FIRST_PAGE + 1u)
#define UNIT          NVM_UNIT

#define REC_MAGIC     0x31525649u   /* "IVR1" */
#define COMMIT_MAGIC  0x454E4F44u   /* "DONE" */

typedef struct __attribute__((packed)) {
  uint32_t magic;
  uint32_t seq;
  uint16_t id;
  uint8_t type;
  uint8_t flags;
  uint16_t len;
  uint16_t reserved;
} rec_hdr_t;

typedef struct __attribute__((packed)) {
  uint32_t magic;
  uint32_t seq;
  uint32_t crc;
  uint32_t reserved;
} rec_commit_t;

_Static_assert(sizeof(rec_hdr_t) == UNIT && sizeof(rec_commit_t) == UNIT, "unit-sized parts");

#define PAD16(x)      (((x) + 15u) & ~15u)
#define BODY_SIZE(n)  PAD16(CRYPTO_GCM_NONCE + (n) + CRYPTO_GCM_TAG)
#define REC_SIZE(n)   (UNIT + BODY_SIZE(n) + UNIT)
#define REC_MAX       REC_SIZE(VLOG_MAX_DATA)

typedef struct {
  uint32_t off;      /* absolute offset in bank 2; 0 = no record */
  uint32_t seq;
  uint16_t len;
  uint8_t type;
  uint8_t flags;
} index_t;

static index_t idx[VLOG_MAX_IDS];
static uint16_t used[NPAGES];      /* bytes up to the last programmed unit */
static uint16_t live[NPAGES];      /* bytes of current records in the page */
static int active = -1;            /* page receiving new records (absolute) */
static uint32_t seq_max;
static uint32_t entry_gen;         /* +1 whenever the set of entries may have changed (not audit / system) */
static uint32_t gc_runs, bad_records;
static uint8_t buf[REC_MAX];       /* one record (flash image) */
static uint32_t dbg_last_off, dbg_last_seq, dbg_last_id;

/* Newest restore commit found by the scan (see vlog.h). */
static uint32_t txn_seq;           /* its seq, 0 = none */
static uint32_t txn_start;         /* first seq of its transaction */
/* Open transaction (RAM only: a reset forgets it, the scan ignores its records). */
static bool txn_on;
static bool txn_cut;               /* test: commit stops before writing */
static uint32_t txn_first;         /* seq of its first record */
static uint32_t txn_count;
static uint32_t stg[VLOG_ID_ENTRY_END];   /* offset of each staged record, 0 = none */

static uint32_t page_of(uint32_t off) { return off / NVM_PAGE_SIZE; }
static uint32_t pidx(uint32_t page) { return page - FIRST_PAGE; }

/* ------------------------------------------------------------------ */
/* Reading records                                                     */

/* Read and check the record at off (header already in hdr). On success the
 * full record is in buf. */
static bool load(uint32_t off, const rec_hdr_t *hdr, uint32_t limit)
{
  uint32_t size = REC_SIZE(hdr->len);
  if (hdr->len > VLOG_MAX_DATA || off + size > limit) return false;
  if (nvm_read(off, buf, size) != NVM_OK) return false;
  const rec_commit_t *c = (const rec_commit_t *)(buf + size - UNIT);
  return c->magic == COMMIT_MAGIC && c->seq == hdr->seq &&
         c->crc == crc32_update(0, buf, size - UNIT);
}

typedef void (*rec_fn)(uint32_t page, uint32_t off, const rec_hdr_t *hdr, uint32_t size);

/* Walk the valid records of a page, resynchronising on 16-byte units after
 * garbage (torn writes). */
static void walk_page(uint32_t page, rec_fn fn)
{
  uint32_t base = page * NVM_PAGE_SIZE;
  uint32_t end = base + used[pidx(page)];
  uint32_t off = base;
  while (off + 3u * UNIT <= end) {
    rec_hdr_t h;
    h.magic = 0;
    if (nvm_read(off, &h, sizeof(h)) == NVM_OK && h.magic == REC_MAGIC && h.id > 0u &&
        h.id < VLOG_MAX_IDS && load(off, &h, end)) {
      uint32_t size = REC_SIZE(h.len);
      fn(page, off, &h, size);
      off += size;
    } else {
      if (h.magic == REC_MAGIC) bad_records++;
      off += UNIT;
    }
  }
}

/* First seq of the transaction committed at seq c: the largest value <= c
 * whose low 16 bits are lo (a transaction is far shorter than 65536 seqs). */
static uint32_t txn_start_of(uint32_t c, uint16_t lo)
{
  uint32_t s = (c & 0xFFFF0000u) | lo;
  if (s > c) s = (s >= 0x10000u) ? s - 0x10000u : 0u;
  return s;
}

static void find_commit(uint32_t page, uint32_t off, const rec_hdr_t *h, uint32_t size)
{
  (void)page; (void)off; (void)size;
  if (h->id == VLOG_ID_TXN && h->seq > txn_seq) {
    txn_seq = h->seq;
    txn_start = txn_start_of(h->seq, h->reserved);
  }
}

/* Does this record take part in the vault (rules in vlog.h)? */
static bool counts(const rec_hdr_t *h)
{
  bool staged = (h->flags & VLOG_FLAG_STAGED) != 0u;
  if (h->id >= VLOG_ID_ENTRY_END || txn_seq == 0u || h->seq > txn_seq) return !staged;
  return staged && h->seq >= txn_start;
}

static void consider(uint32_t page, uint32_t off, const rec_hdr_t *h, uint32_t size)
{
  index_t *e = &idx[h->id];
  if (h->seq > seq_max) {
    seq_max = h->seq;
    active = (int)page;
  }
  if (!counts(h)) {
    return;                                   /* uncommitted, or replaced by a restore: stale */
  }
  if (e->off != 0u && h->seq <= e->seq) {
    return;                                   /* older version or GC duplicate: stale */
  }
  if (e->off != 0u) {
    live[pidx(page_of(e->off))] = (uint16_t)(live[pidx(page_of(e->off))] - REC_SIZE(e->len));
  }
  if (h->id < VLOG_ID_ENTRY_END) entry_gen++;
  e->off = off;
  e->seq = h->seq;
  e->len = h->len;
  e->type = h->type;
  e->flags = h->flags;
  live[pidx(page)] = (uint16_t)(live[pidx(page)] + size);
}

void vlog_reset(void)
{
  entry_gen++;                                 /* never reset: readers compare it */
  memset(idx, 0, sizeof(idx));
  memset(used, 0, sizeof(used));
  memset(live, 0, sizeof(live));
  active = -1;
  seq_max = 0;
  bad_records = 0;
  txn_seq = 0;
  txn_start = 0;
  txn_on = false;
  txn_count = 0;
  memset(stg, 0, sizeof(stg));
}

void vlog_scan(void)
{
  vlog_reset();
  for (uint32_t p = FIRST_PAGE; p <= LAST_PAGE; p++) {
    uint32_t base = p * NVM_PAGE_SIZE;
    for (int32_t u = (int32_t)(NVM_PAGE_SIZE / UNIT) - 1; u >= 0; u--) {
      if (!nvm_is_erased(base + (uint32_t)u * UNIT, UNIT)) {
        used[pidx(p)] = (uint16_t)((uint32_t)(u + 1) * UNIT);
        break;
      }
    }
  }
  for (uint32_t p = FIRST_PAGE; p <= LAST_PAGE; p++) {       /* the newest commit decides what counts */
    if (used[pidx(p)] != 0u) walk_page(p, find_commit);
  }
  bad_records = 0;                                            /* counted again by the second walk */
  for (uint32_t p = FIRST_PAGE; p <= LAST_PAGE; p++) {
    if (used[pidx(p)] != 0u) walk_page(p, consider);
  }
}

/* ------------------------------------------------------------------ */
/* Space management and garbage collection                             */

static uint32_t erased_pages(void)
{
  uint32_t n = 0;
  for (uint32_t i = 0; i < NPAGES; i++) n += (used[i] == 0u);
  return n;
}

static int find_erased(int except)
{
  for (uint32_t p = FIRST_PAGE; p <= LAST_PAGE; p++) {
    if (used[pidx(p)] == 0u && (int)p != except) return (int)p;
  }
  return -1;
}

static uint32_t gc_dest;    /* page receiving the copies of the current round */

static void copy_live(uint32_t page, uint32_t off, const rec_hdr_t *h, uint32_t size)
{
  index_t *e = &idx[h->id];
  bool current = e->off == off;
  bool staged = txn_on && h->id < VLOG_ID_ENTRY_END && stg[h->id] == off;   /* open transaction */
  if (!current && !staged) return;                         /* not the current version */
  uint32_t dst = gc_dest * NVM_PAGE_SIZE + used[pidx(gc_dest)];
  if (nvm_program(dst, buf, size) != NVM_OK) return;       /* keep the old copy */
  if (current) e->off = dst;
  if (staged) stg[h->id] = dst;
  used[pidx(gc_dest)] = (uint16_t)(used[pidx(gc_dest)] + size);
  live[pidx(gc_dest)] = (uint16_t)(live[pidx(gc_dest)] + size);
  live[pidx(page)] = (uint16_t)(live[pidx(page)] - size);
}

vlog_result_t vlog_gc(void)
{
  int victim = -1;
  uint32_t best = 0;
  for (uint32_t p = FIRST_PAGE; p <= LAST_PAGE; p++) {
    uint32_t i = pidx(p);
    uint32_t stale = (uint32_t)used[i] - live[i];
    if ((int)p != active && used[i] != 0u && stale > best) {
      best = stale;
      victim = (int)p;
    }
  }
  int dest = find_erased(victim);
  if (victim < 0 || dest < 0) return VLOG_ERR_FULL;

  gc_dest = (uint32_t)dest;
  walk_page((uint32_t)victim, copy_live);
  if (live[pidx((uint32_t)victim)] != 0u) return VLOG_ERR_FLASH;   /* a copy failed */
  if (nvm_erase_page((uint32_t)victim) != NVM_OK) return VLOG_ERR_FLASH;
  used[pidx((uint32_t)victim)] = 0;
  active = dest;
  gc_runs++;
  return VLOG_OK;
}

/* Make room for size bytes in the active page. */
static vlog_result_t ensure_space(uint32_t size)
{
  for (int round = 0; round < (int)NPAGES; round++) {
    if (active >= 0 && used[pidx((uint32_t)active)] + size <= NVM_PAGE_SIZE) return VLOG_OK;
    if (erased_pages() >= 2u) {                 /* keep one erased page for GC */
      active = find_erased(-1);
      return VLOG_OK;
    }
    vlog_result_t r = vlog_gc();
    if (r != VLOG_OK) return r;
  }
  return VLOG_ERR_FULL;
}

/* ------------------------------------------------------------------ */
/* Writing                                                             */

static vlog_result_t write_record(uint16_t id, uint8_t type, uint8_t flags, uint16_t reserved, const void *data,
                                  uint16_t len)
{
  const uint8_t *key = vault_key();
  if (key == NULL) return VLOG_ERR_LOCKED;
  if (id == 0u || id >= VLOG_MAX_IDS) return VLOG_ERR_NOT_FOUND;
  if (len > VLOG_MAX_DATA) return VLOG_ERR_TOO_BIG;

  uint32_t size = REC_SIZE(len);
  vlog_result_t r = ensure_space(size);
  if (r != VLOG_OK) return r;

  memset(buf, 0, size);
  rec_hdr_t *h = (rec_hdr_t *)buf;
  h->magic = REC_MAGIC;
  h->seq = seq_max + 1u;
  h->id = id;
  h->type = type;
  h->flags = flags;
  h->len = len;
  h->reserved = reserved;
  uint8_t *nonce = buf + UNIT;
  uint8_t *ct = nonce + CRYPTO_GCM_NONCE;
  uint8_t *tag = ct + len;
  if (!crypto_random(nonce, CRYPTO_GCM_NONCE) ||
      !crypto_gcm_encrypt(key, nonce, h, sizeof(*h), data, ct, len, tag)) {
    crypto_wipe(buf, size);
    return VLOG_ERR_CRYPTO;
  }
  rec_commit_t *c = (rec_commit_t *)(buf + size - UNIT);
  c->magic = COMMIT_MAGIC;
  c->seq = h->seq;
  c->crc = crc32_update(0, buf, size - UNIT);

  uint32_t page = (uint32_t)active;
  uint32_t off = page * NVM_PAGE_SIZE + used[pidx(page)];
  used[pidx(page)] = (uint16_t)(used[pidx(page)] + size);   /* even on failure: unit may be dirty */
  if (nvm_program(off, buf, size) != NVM_OK) return VLOG_ERR_FLASH;

  rec_hdr_t hdr = *h;
  dbg_last_off = off;
  dbg_last_seq = hdr.seq;
  dbg_last_id = hdr.id;
  if (flags & VLOG_FLAG_STAGED) {               /* counts only after the commit: keep it apart */
    if (hdr.seq > seq_max) {
      seq_max = hdr.seq;
      active = (int)page;
    }
    stg[id] = off;
    live[pidx(page)] = (uint16_t)(live[pidx(page)] + size);
  } else {
    consider(page, off, &hdr, size);
  }
  return VLOG_OK;
}

static bool present(uint16_t id)
{
  return id != 0u && id < VLOG_MAX_IDS && idx[id].off != 0u && !(idx[id].flags & VLOG_FLAG_DELETED);
}

static vlog_result_t delete_any(uint16_t id)
{
  if (!present(id)) return VLOG_ERR_NOT_FOUND;
  return write_record(id, idx[id].type, VLOG_FLAG_DELETED, 0, NULL, 0);
}

vlog_result_t vlog_put(uint16_t id, uint8_t type, const void *data, uint16_t len)
{
  if (id >= VLOG_ID_ENTRY_END) return VLOG_ERR_NOT_FOUND;
  return write_record(id, type, 0, 0, data, len);
}

vlog_result_t vlog_delete(uint16_t id)
{
  if (id >= VLOG_ID_ENTRY_END) return VLOG_ERR_NOT_FOUND;
  /* the application deletes only after the owner held B4 for this entry (kconfirm.h) */
  if (kernel_serving((const void *)vlog_delete) && !kconfirm_take(KC_OP_DELETE, id)) return VLOG_ERR_LOCKED;
  return delete_any(id);
}

/* ------------------------------------------------------------------ */
/* Reading                                                             */

bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len)
{
  if (id >= VLOG_ID_ENTRY_END || !present(id)) return false;
  if (type) *type = idx[id].type;
  if (len) *len = idx[id].len;
  return true;
}

static vlog_result_t get_any(uint16_t id, uint8_t *type, void *out, uint16_t max, uint16_t *len)
{
  const uint8_t *key = vault_key();
  if (key == NULL) return VLOG_ERR_LOCKED;
  if (!present(id)) return VLOG_ERR_NOT_FOUND;
  if (idx[id].len > max) return VLOG_ERR_TOO_BIG;

  rec_hdr_t h;
  uint32_t off = idx[id].off;
  if (nvm_read(off, &h, sizeof(h)) != NVM_OK || !load(off, &h, off + REC_SIZE(idx[id].len))) {
    return VLOG_ERR_FLASH;
  }
  const uint8_t *nonce = buf + UNIT;
  const uint8_t *ct = nonce + CRYPTO_GCM_NONCE;
  bool ok = crypto_gcm_decrypt(key, nonce, &h, sizeof(h), ct, out, h.len, ct + h.len);
  crypto_wipe(buf, REC_SIZE(h.len));
  if (!ok) return VLOG_ERR_AUTH;
  if (type) *type = h.type;
  if (len) *len = h.len;
  return VLOG_OK;
}

vlog_result_t vlog_get(uint16_t id, uint8_t *type, void *out, uint16_t max, uint16_t *len)
{
  if (id >= VLOG_ID_ENTRY_END) return VLOG_ERR_NOT_FOUND;
  return get_any(id, type, out, max, len);
}

uint16_t vlog_newest(uint16_t first, uint16_t count)
{
  uint16_t best = 0;
  uint32_t best_seq = 0;
  for (uint32_t id = first; id < (uint32_t)first + count && id < VLOG_MAX_IDS; id++) {
    if (present((uint16_t)id) && idx[id].seq > best_seq) {
      best_seq = idx[id].seq;
      best = (uint16_t)id;
    }
  }
  return best;
}

vlog_result_t vlog_audit_put(uint16_t id, uint8_t type, const void *data, uint16_t len)
{
  if (id < VLOG_ID_ENTRY_END || id >= VLOG_ID_SYSTEM) return VLOG_ERR_NOT_FOUND;
  return write_record(id, type, 0, 0, data, len);
}

vlog_result_t vlog_audit_get(uint16_t id, uint8_t *type, void *out, uint16_t max, uint16_t *len)
{
  if (id < VLOG_ID_ENTRY_END || id >= VLOG_ID_SYSTEM) return VLOG_ERR_NOT_FOUND;
  return get_any(id, type, out, max, len);
}

vlog_result_t vlog_sys_put(const void *data, uint16_t len)
{
  return write_record(VLOG_ID_SYSTEM, VLOG_TYPE_SYSTEM, 0, 0, data, len);
}

vlog_result_t vlog_sys_get(void *buf, uint16_t max, uint16_t *len)
{
  return get_any(VLOG_ID_SYSTEM, NULL, buf, max, len);
}

bool vlog_sys_exists(void) { return present(VLOG_ID_SYSTEM); }

vlog_result_t vlog_sys_delete(void) { return delete_any(VLOG_ID_SYSTEM); }

static bool dev_id(uint16_t id) { return id == VLOG_ID_SYSTEM || id == VLOG_ID_PAIR; }

vlog_result_t vlog_dev_put(uint16_t id, const void *data, uint16_t len)
{
  if (!dev_id(id)) return VLOG_ERR_NOT_FOUND;
  return write_record(id, id == VLOG_ID_SYSTEM ? VLOG_TYPE_SYSTEM : VLOG_TYPE_PAIR, 0, 0, data, len);
}

vlog_result_t vlog_dev_get(uint16_t id, void *out, uint16_t max, uint16_t *len)
{
  if (!dev_id(id)) return VLOG_ERR_NOT_FOUND;
  return get_any(id, NULL, out, max, len);
}

bool vlog_dev_exists(uint16_t id) { return dev_id(id) && present(id); }

vlog_result_t vlog_dev_delete(uint16_t id) { return dev_id(id) ? delete_any(id) : VLOG_ERR_NOT_FOUND; }

/* ------------------------------------------------------------------ */
/* Transactions (restore)                                              */

vlog_result_t vlog_txn_begin(void)
{
  if (vault_key() == NULL) return VLOG_ERR_LOCKED;
  if (txn_on) vlog_txn_abort();
  memset(stg, 0, sizeof(stg));
  txn_first = seq_max + 1u;
  txn_count = 0;
  txn_on = true;
  return VLOG_OK;
}

vlog_result_t vlog_txn_put(uint16_t id, uint8_t type, const void *data, uint16_t len)
{
  if (!txn_on) return VLOG_ERR_NOT_FOUND;
  if (id == 0u || id >= VLOG_ID_ENTRY_END || stg[id] != 0u) return VLOG_ERR_NOT_FOUND;
  if (seq_max + 2u - txn_first >= 0xFFFFu) return VLOG_ERR_FULL;   /* keep the 16-bit start unambiguous */
  vlog_result_t r = write_record(id, type, VLOG_FLAG_STAGED, 0, data, len);
  if (r == VLOG_OK) txn_count++;
  return r;
}

vlog_result_t vlog_txn_commit(void)
{
  if (!txn_on) return VLOG_ERR_NOT_FOUND;
  if (txn_cut) return VLOG_ERR_FLASH;            /* test: as if the power failed here */
  vlog_result_t r = write_record(VLOG_ID_TXN, VLOG_TYPE_TXN, 0, (uint16_t)(txn_first & 0xFFFFu), NULL, 0);
  if (r != VLOG_OK) {
    vlog_txn_abort();
    return r;
  }
  txn_on = false;
  vlog_scan();                                   /* the index follows the new set (same rules as at boot) */
  return VLOG_OK;
}

void vlog_txn_abort(void)
{
  if (!txn_on) return;
  txn_on = false;
  vlog_scan();                                   /* the staged records become stale */
}

bool vlog_txn_active(void) { return txn_on; }

void vlog_txn_test_cut(bool on) { txn_cut = on; }

uint16_t vlog_new_id(void)
{
  for (uint16_t id = 1; id < VLOG_ID_ENTRY_END; id++) {
    if (idx[id].off == 0u || (idx[id].flags & VLOG_FLAG_DELETED)) return id;
  }
  return 0;
}

uint16_t vlog_next(uint16_t after)
{
  for (uint16_t id = (uint16_t)(after + 1u); id < VLOG_ID_ENTRY_END; id++) {
    if (vlog_exists(id, NULL, NULL)) return id;
  }
  return 0;
}

/* Debug: where the current version of id lives. */
uint32_t vlog_debug_offset(uint16_t id)
{
  return (id > 0u && id < VLOG_MAX_IDS) ? idx[id].off : 0u;
}

void vlog_debug_dump(uint16_t id, void (*print)(const char *fmt, ...))
{
  if (id >= VLOG_MAX_IDS) return;
  rec_hdr_t h;
  memset(&h, 0, sizeof(h));
  (void)nvm_read(idx[id].off, &h, sizeof(h));
  print("  idx[%u]: off 0x%05lX seq %lu len %u | flash hdr: id %u seq %lu len %u | last write: id %lu off 0x%05lX seq %lu | seq_max %lu active %d\n",
        id, (unsigned long)idx[id].off, (unsigned long)idx[id].seq, idx[id].len, h.id, (unsigned long)h.seq, h.len,
        (unsigned long)dbg_last_id, (unsigned long)dbg_last_off, (unsigned long)dbg_last_seq,
        (unsigned long)seq_max, active);
}

void vlog_get_stats(vlog_stats_t *st)
{
  memset(st, 0, sizeof(*st));
  for (uint16_t id = 1; id < VLOG_MAX_IDS; id++) {
    if (idx[id].off == 0u || id == VLOG_ID_TXN) continue;
    if (idx[id].flags & VLOG_FLAG_DELETED) st->tombstones++; else st->records++;
  }
  for (uint32_t i = 0; i < NPAGES; i++) {
    st->live_bytes += live[i];
    st->stale_bytes += (uint32_t)used[i] - live[i];
    st->free_bytes += NVM_PAGE_SIZE - used[i];
    st->erased_pages += (used[i] == 0u);
  }
  st->gc_runs = gc_runs;
  st->seq = seq_max;
  st->entry_gen = entry_gen;
  st->bad_records = bad_records;
  st->txn_seq = txn_seq;
  st->staged = txn_on ? txn_count : 0u;
}

const char *vlog_result_name(vlog_result_t r)
{
  static const char *const n[] = { "ok", "vault locked", "not found", "vault full", "too big", "flash error",
                                    "crypto error (RNG/AES)", "no free id", "authentication failed" };
  return (r <= VLOG_ERR_AUTH) ? n[r] : "?";
}
