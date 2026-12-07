/* Encrypted record log, see vlog.h. */
#include "vlog.h"

#include <string.h>

#include "crc32.h"
#include "crypto.h"
#include "nvm.h"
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
static uint32_t gc_runs, bad_records;
static uint8_t buf[REC_MAX];       /* one record (flash image) */
static uint32_t dbg_last_off, dbg_last_seq, dbg_last_id;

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

static void consider(uint32_t page, uint32_t off, const rec_hdr_t *h, uint32_t size)
{
  index_t *e = &idx[h->id];
  if (h->seq > seq_max) {
    seq_max = h->seq;
    active = (int)page;
  }
  if (e->off != 0u && h->seq <= e->seq) {
    return;                                   /* older version or GC duplicate: stale */
  }
  if (e->off != 0u) {
    live[pidx(page_of(e->off))] = (uint16_t)(live[pidx(page_of(e->off))] - REC_SIZE(e->len));
  }
  e->off = off;
  e->seq = h->seq;
  e->len = h->len;
  e->type = h->type;
  e->flags = h->flags;
  live[pidx(page)] = (uint16_t)(live[pidx(page)] + size);
}

void vlog_reset(void)
{
  memset(idx, 0, sizeof(idx));
  memset(used, 0, sizeof(used));
  memset(live, 0, sizeof(live));
  active = -1;
  seq_max = 0;
  bad_records = 0;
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
  if (e->off != off) return;                               /* not the current version */
  uint32_t dst = gc_dest * NVM_PAGE_SIZE + used[pidx(gc_dest)];
  if (nvm_program(dst, buf, size) != NVM_OK) return;       /* keep the old copy */
  e->off = dst;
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

static vlog_result_t write_record(uint16_t id, uint8_t type, uint8_t flags, const void *data, uint16_t len)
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
  consider(page, off, &hdr, size);
  return VLOG_OK;
}

static bool present(uint16_t id)
{
  return id != 0u && id < VLOG_MAX_IDS && idx[id].off != 0u && !(idx[id].flags & VLOG_FLAG_DELETED);
}

static vlog_result_t delete_any(uint16_t id)
{
  if (!present(id)) return VLOG_ERR_NOT_FOUND;
  return write_record(id, idx[id].type, VLOG_FLAG_DELETED, NULL, 0);
}

vlog_result_t vlog_put(uint16_t id, uint8_t type, const void *data, uint16_t len)
{
  if (id >= VLOG_ID_ENTRY_END) return VLOG_ERR_NOT_FOUND;
  return write_record(id, type, 0, data, len);
}

vlog_result_t vlog_delete(uint16_t id)
{
  if (id >= VLOG_ID_ENTRY_END) return VLOG_ERR_NOT_FOUND;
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

vlog_result_t vlog_audit_put(uint16_t id, uint8_t type, const void *data, uint16_t len)
{
  if (id < VLOG_ID_ENTRY_END || id >= VLOG_ID_SYSTEM) return VLOG_ERR_NOT_FOUND;
  return write_record(id, type, 0, data, len);
}

vlog_result_t vlog_audit_get(uint16_t id, uint8_t *type, void *out, uint16_t max, uint16_t *len)
{
  if (id < VLOG_ID_ENTRY_END || id >= VLOG_ID_SYSTEM) return VLOG_ERR_NOT_FOUND;
  return get_any(id, type, out, max, len);
}

vlog_result_t vlog_sys_put(const void *data, uint16_t len)
{
  return write_record(VLOG_ID_SYSTEM, VLOG_TYPE_SYSTEM, 0, data, len);
}

vlog_result_t vlog_sys_get(void *buf, uint16_t max, uint16_t *len)
{
  return get_any(VLOG_ID_SYSTEM, NULL, buf, max, len);
}

bool vlog_sys_exists(void) { return present(VLOG_ID_SYSTEM); }

vlog_result_t vlog_sys_delete(void) { return delete_any(VLOG_ID_SYSTEM); }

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
    if (idx[id].off == 0u) continue;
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
  st->bad_records = bad_records;
}

const char *vlog_result_name(vlog_result_t r)
{
  static const char *const n[] = { "ok", "vault locked", "not found", "vault full", "too big", "flash error",
                                    "crypto error (RNG/AES)", "no free id", "authentication failed" };
  return (r <= VLOG_ERR_AUTH) ? n[r] : "?";
}
