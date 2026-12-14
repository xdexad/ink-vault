/* The vault drive, see vdrive.h.
 *
 * Layout (512-byte sectors, 1 sector per cluster):
 *   0        boot sector
 *   1 .. 6   FAT 1 (FAT12)        7 .. 12  FAT 2 (the same)
 *   13 .. 20 root directory, 128 entries
 *   21 ..    data: cluster 2 = sector 21
 * Files get consecutive clusters in this order: README.TXT, FILES.TXT, then the vault files. */
#include "vdrive.h"

#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "cycles.h"
#include "entries.h"
#include "main.h"
#include "secret_ram.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"

#define SPF          6u                      /* sectors per FAT: 6 * 512 * 2 / 3 = 2048 entries */
#define FAT1         1u
#define FAT2         (FAT1 + SPF)
#define ROOT         (FAT2 + SPF)
#define ROOT_ENTRIES 128u
#define ROOT_SECTORS (ROOT_ENTRIES * 32u / MSC_BLOCK_SIZE)
#define DATA         (ROOT + ROOT_SECTORS)
#define CLUSTERS     (VDRIVE_BLOCKS - DATA)  /* 2027: FAT12 (< 4085) */
#define FAT_DATE     ((uint16_t)(((2026u - 1980u) << 9) | (12u << 5) | 1u))
#define FAT_TIME     ((uint16_t)(12u << 11))
#define LIST_MAX     2048u                   /* FILES.TXT */
#define SCAN_SLICE_US 3000u
/* A re-insert keeps the medium away until the computer has been told "no medium" (it polls about every 2 s) and
 * then REINSERT_SETTLE_MS more, so its desktop has unmounted the old volume: one that never saw the medium go, or
 * saw it come back too soon, keeps the old volume mounted with stale cached files. At most REINSERT_MAX_MS (no
 * computer, or one that does not poll). */
#define REINSERT_SETTLE_MS 3000u
#define REINSERT_MAX_MS    12000u

static const char readme[] =
  "InkVault drive\r\n"
  "==============\r\n"
  "\r\n"
  "This drive exists only while the InkVault vault is unlocked and disappears\r\n"
  "when the device locks. Nothing on it is stored: the device (firmware v" FW_VERSION ")\r\n"
  "builds every sector when the computer reads it.\r\n"
  "\r\n"
  "Vault files (a VPN profile, a certificate, a key file) are notes whose binding\r\n"
  "is \"file:<name>\". They appear here only after you allow it on the device:\r\n"
  "menu > drive files, hold B4. They stay until the vault locks or you hide them\r\n"
  "again. FILES.TXT says how many there are and whether they are shown.\r\n"
  "\r\n"
  "To store a file in the vault, copy it here (up to 3900 bytes) and eject the\r\n"
  "drive or wait a moment: the device shows its name and size, and a hold of B4\r\n"
  "keeps it as a vault file. Anything else written here is forgotten when the\r\n"
  "drive is re-inserted or the vault locks.\r\n"
  "\r\n"
  "InkVault works as a plain USB keyboard without any software.\r\n"
  "Desktop app and local AI agent (Linux), source and install guide:\r\n"
  "  https://github.com/xdexad/ink-vault\r\n";

typedef struct {
  uint16_t id;                               /* vault entry (0: README / FILES.TXT) */
  uint16_t size;
  char name[VDRIVE_NAME_MAX + 1];
} vfile_t;

typedef struct {
  uint16_t first;                            /* first cluster (0: empty file) */
  uint16_t clusters;
  uint32_t size;
  uint16_t id;
  uint8_t kind;                              /* K_README, K_LIST, K_VAULT */
} layout_t;

enum { K_README = 0, K_LIST, K_VAULT };

static struct {
  bool inserted;                             /* medium given to the computer */
  bool hidden;                               /* console: kept ejected until the next unlock */
  bool files_on;                             /* the owner allowed the vault files */
  bool scanning;
  bool have;                                 /* found[] is the result of a complete scan */
  uint32_t scan_gen;                         /* entry_gen the scan started from */
  uint16_t scan_last;
  uint8_t scan_n, scan_dup;
  uint32_t have_gen;
  uint32_t have_sum;                         /* checksum of found[] (ids, names, sizes) */
  uint8_t n, dup;                            /* vault files found, duplicate names left out */
  uint32_t shown_gen;                        /* entry_gen of what the computer was given */
  uint32_t shown_sum;
  bool shown_files;
  bool reinsert;                             /* ejected for a change: insert again (see REINSERT_SETTLE_MS) */
  bool seen;                                 /* since then the computer was told "no medium" */
  uint32_t eject_ms, seen_ms;                /* when */
  uint32_t eject_seen;                       /* usb_msc_no_medium_answers() at that eject */
  uint32_t last_eject;                       /* console: tick of the last re-insert's eject, */
  uint32_t last_seen, last_insert;           /* then ms after it + 1 (0 = not yet) */
  uint32_t ejects, plain_inserts;            /* console: re-insert ejects, inserts without one */
  uint8_t nl;                                /* files in the layout */
  layout_t lay[2u + VDRIVE_FILES];
  uint16_t list_len;
  uint16_t cache_id;                         /* entry whose notes are in cache[] */
  uint16_t cache_len;
} s;

/* What the computer wrote (sectors kept in the secret RAM until the next eject): reads see it, and a new file in
 * the root directory is offered to the owner (vdrive_incoming). Of the boot sector only the state byte may change. */
#define OVL_SLOTS      24u
#define INCOMING_QUIET_MS 1500u
static uint16_t ovl_lba[OVL_SLOTS];          /* the sector + 1; 0 = free */
static uint8_t ovl[OVL_SLOTS][MSC_BLOCK_SIZE] SECRET_RAM_APP;
static struct {
  bool dirty;                                /* written since the last look */
  uint32_t wr_ms;
  bool pending, too_big, full;
  uint16_t first, size;
  char name[VDRIVE_NAME_MAX + 1];
  uint32_t writes, refused;                  /* console */
} in;

static vfile_t found[VDRIVE_FILES];
static vfile_t scan_found[VDRIVE_FILES];
static uint8_t root[ROOT_ENTRIES * 32u] SECRET_RAM_APP;
static char list[LIST_MAX] SECRET_RAM_APP;
static uint8_t cache[ENTRY_NOTES_MAX] SECRET_RAM_APP;

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }

static uint32_t entry_gen(void)
{
  vlog_stats_t st;
  vlog_get_stats(&st);
  return st.entry_gen;
}

static void cache_drop(void)
{
  crypto_wipe(cache, sizeof(cache));
  s.cache_id = 0;
  s.cache_len = 0;
}

/* ------------------------------------------------------------------ */
/* Finding the vault files (in slices)                                 */

static bool name_char(char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
         c == '-' || c == '+';
}

/* "file:<name>" -> name (false if it is not one, or the name is not allowed). */
static bool file_name(const char *url, uint16_t len, char out[VDRIVE_NAME_MAX + 1])
{
  if (len < 6u || memcmp(url, "file:", 5) != 0 || len - 5u > VDRIVE_NAME_MAX) return false;
  uint16_t n = (uint16_t)(len - 5u);
  bool other = false;
  for (uint16_t i = 0; i < n; i++) {
    char c = url[5u + i];
    if (!name_char(c)) return false;
    if (c != '.') other = true;
  }
  if (!other || url[5] == '.') return false;
  memcpy(out, url + 5, n);
  out[n] = '\0';
  return true;
}

static bool same_name(const char *a, const char *b)
{
  for (;; a++, b++) {
    char x = (*a >= 'a' && *a <= 'z') ? (char)(*a - 32) : *a, y = (*b >= 'a' && *b <= 'z') ? (char)(*b - 32) : *b;
    if (x != y) return false;
    if (x == '\0') return true;
  }
}

static void scan_begin(uint32_t gen)
{
  s.scanning = true;
  s.scan_gen = gen;
  s.scan_last = 0;
  s.scan_n = s.scan_dup = 0;
}

static void scan_entry(uint16_t id)
{
  uint8_t type = 0;
  if (!vlog_exists(id, &type, NULL) || type != ENTRY_NOTE) return;
  char url[5u + VDRIVE_NAME_MAX + 1u];
  entry_want_t w[2] = { { FIELD_URL, url, sizeof(url) - 1u, 0, false },
                        { FIELD_NOTES, cache, sizeof(cache), 0, false } };   /* its length (wiped below) */
  vlog_result_t r = entry_fields(id, w, 2);
  uint16_t size = w[1].len;
  crypto_wipe(cache, sizeof(cache));
  s.cache_id = 0;
  char name[VDRIVE_NAME_MAX + 1];
  if (r != VLOG_OK || w[0].cut || !file_name(url, w[0].len, name)) return;
  for (uint8_t i = 0; i < s.scan_n; i++) {
    if (same_name(scan_found[i].name, name)) {
      s.scan_dup++;
      return;
    }
  }
  if (s.scan_n >= VDRIVE_FILES) {
    s.scan_dup++;
    return;
  }
  vfile_t *f = &scan_found[s.scan_n++];
  f->id = id;
  f->size = size;
  memcpy(f->name, name, sizeof(f->name));
}

static uint32_t list_sum(const vfile_t *f, uint8_t n)
{
  uint32_t h = 2166136261u;
  for (uint8_t i = 0; i < n; i++) {
    const uint8_t *p = (const uint8_t *)&f[i];
    for (size_t k = 0; k < sizeof(vfile_t); k++) h = (h ^ p[k]) * 16777619u;
  }
  return h ^ n;
}

/* true when the scan is complete */
static bool scan_step(uint32_t budget_us)
{
  uint32_t per_us = SystemCoreClock / 1000000u, c0 = cycles_now();
  for (;;) {
    uint16_t id = vlog_next(s.scan_last);
    if (id == 0u) break;
    scan_entry(id);
    s.scan_last = id;
    if (budget_us != 0u && (cycles_now() - c0) / per_us >= budget_us) return false;
  }
  memset(found, 0, sizeof(found));
  memcpy(found, scan_found, sizeof(vfile_t) * s.scan_n);
  memset(scan_found, 0, sizeof(scan_found));
  s.n = s.scan_n;
  s.dup = s.scan_dup;
  s.have_gen = s.scan_gen;
  s.have_sum = list_sum(found, s.n);
  s.have = true;
  s.scanning = false;
  return true;
}

/* ------------------------------------------------------------------ */
/* Layout: the files, their clusters, the root directory                */

static void dir_entry(uint8_t *e, const char name11[11], uint8_t attr, uint16_t cluster, uint32_t size)
{
  memset(e, 0, 32);
  memcpy(e, name11, 11);
  e[11] = attr;
  put16(&e[14], FAT_TIME);
  put16(&e[16], FAT_DATE);
  put16(&e[18], FAT_DATE);
  put16(&e[22], FAT_TIME);
  put16(&e[24], FAT_DATE);
  put16(&e[26], cluster);
  put32(&e[28], size);
}

static char sfn_char(char c)
{
  if (c >= 'a' && c <= 'z') return (char)(c - 32);
  if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') return c;
  return '_';
}

/* An 8.3 alias that cannot collide: up to 5 characters of the name, "~", the file's two-digit number, and
 * the first 3 characters of the extension. Computers show the long name. */
static void short_name(const char *name, unsigned index, char out[11])
{
  memset(out, ' ', 11);
  const char *dot = strrchr(name, '.');
  unsigned b = 0;
  for (const char *p = name; *p && p != dot && b < 5u; p++) out[b++] = sfn_char(*p);
  if (b == 0u) out[b++] = 'F';
  out[b++] = '~';
  out[b++] = (char)('0' + (index / 10u) % 10u);
  out[b++] = (char)('0' + index % 10u);
  if (dot) {
    for (unsigned k = 0; k < 3u && dot[1u + k]; k++) out[8u + k] = sfn_char(dot[1u + k]);
  }
}

static uint8_t lfn_sum(const char sfn[11])
{
  uint8_t sum = 0;
  for (unsigned i = 0; i < 11u; i++) sum = (uint8_t)(((sum & 1u) << 7) + (sum >> 1) + (uint8_t)sfn[i]);
  return sum;
}

/* Long-name entries (VFAT) before the 8.3 entry: 13 UCS-2 characters each, the last part first. */
static unsigned put_lfn(uint8_t *e, const char *name, const char sfn[11])
{
  static const uint8_t ofs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
  unsigned len = (unsigned)strlen(name), parts = (len + 12u) / 13u;
  uint8_t sum = lfn_sum(sfn);
  for (unsigned p = parts; p > 0u; p--) {
    uint8_t *d = e + (parts - p) * 32u;
    memset(d, 0, 32);
    d[0] = (uint8_t)(p | (p == parts ? 0x40u : 0u));
    d[11] = 0x0F;
    d[13] = sum;
    for (unsigned k = 0; k < 13u; k++) {
      unsigned i = (p - 1u) * 13u + k;
      uint16_t c = i < len ? (uint16_t)(uint8_t)name[i] : (i == len ? 0x0000u : 0xFFFFu);
      put16(&d[ofs[k]], c);
    }
  }
  return parts;
}

static void make_list(void)
{
  int n = 0;
  n += snprintf(list + n, LIST_MAX - (size_t)n, "InkVault drive: vault files\r\n===========================\r\n\r\n");
  if (s.n == 0u) {
    n += snprintf(list + n, LIST_MAX - (size_t)n,
                  "No vault files. A note with the binding \"file:<name>\" (for example\r\n"
                  "file:office.ovpn) appears here as a file of that name.\r\n");
  } else if (!s.files_on) {
    n += snprintf(list + n, LIST_MAX - (size_t)n,
                  "%u vault file%s, not shown. To show them: on the device open\r\n"
                  "menu > drive files and hold B4. They stay until the vault locks.\r\n", s.n, s.n == 1u ? "" : "s");
  } else {
    n += snprintf(list + n, LIST_MAX - (size_t)n, "%u vault file%s, shown until the vault locks:\r\n\r\n", s.n,
                  s.n == 1u ? "" : "s");
    for (uint8_t i = 0; i < s.n && n < (int)LIST_MAX - 64; i++) {
      n += snprintf(list + n, LIST_MAX - (size_t)n, "  %-40s %5u bytes\r\n", found[i].name, found[i].size);
    }
  }
  if (s.dup && n < (int)LIST_MAX - 96) {
    n += snprintf(list + n, LIST_MAX - (size_t)n, "\r\n%u more left out (a name used twice, or more than %u files).\r\n",
                  s.dup, (unsigned)VDRIVE_FILES);
  }
  s.list_len = (uint16_t)(n < (int)LIST_MAX ? n : (int)LIST_MAX - 1);
}

static void layout(void)
{
  make_list();
  memset(root, 0, sizeof(root));
  memset(s.lay, 0, sizeof(s.lay));
  uint16_t next = 2;
  s.nl = 0;
  uint32_t sizes[2u + VDRIVE_FILES];
  sizes[s.nl] = sizeof(readme) - 1u;
  s.lay[s.nl++].kind = K_README;
  sizes[s.nl] = s.list_len;
  s.lay[s.nl++].kind = K_LIST;
  if (s.files_on) {
    for (uint8_t i = 0; i < s.n; i++) {
      s.lay[s.nl].kind = K_VAULT;
      s.lay[s.nl].id = found[i].id;
      sizes[s.nl++] = found[i].size;
    }
  }
  for (uint8_t i = 0; i < s.nl; i++) {
    layout_t *l = &s.lay[i];
    l->size = sizes[i];
    l->clusters = (uint16_t)((sizes[i] + MSC_BLOCK_SIZE - 1u) / MSC_BLOCK_SIZE);
    l->first = l->clusters ? next : 0u;
    next = (uint16_t)(next + l->clusters);
  }
  unsigned k = 0;
  dir_entry(&root[32u * k++], "INKVAULT   ", 0x08, 0, 0);                              /* volume label */
  dir_entry(&root[32u * k++], "README  TXT", 0x01, s.lay[0].first, s.lay[0].size);    /* read-only */
  dir_entry(&root[32u * k++], "FILES   TXT", 0x01, s.lay[1].first, s.lay[1].size);
  for (uint8_t i = 2; i < s.nl; i++) {
    const vfile_t *f = &found[i - 2u];
    char sfn[11];
    short_name(f->name, i - 2u, sfn);
    k += put_lfn(&root[32u * k], f->name, sfn);
    dir_entry(&root[32u * k++], sfn, 0x01, s.lay[i].first, s.lay[i].size);
  }
  s.shown_gen = s.have_gen;
  s.shown_sum = s.have_sum;
  s.shown_files = s.files_on;
  cache_drop();
}

/* ------------------------------------------------------------------ */
/* Sectors                                                              */

static uint16_t fat_entry(uint32_t c)
{
  if (c == 0u) return 0xFF8u;
  if (c == 1u) return 0xFFFu;
  for (uint8_t i = 0; i < s.nl; i++) {
    const layout_t *l = &s.lay[i];
    if (l->clusters && c >= l->first && c < (uint32_t)l->first + l->clusters) {
      return c + 1u == (uint32_t)l->first + l->clusters ? 0xFFFu : (uint16_t)(c + 1u);
    }
  }
  return 0u;
}

static uint8_t fat_byte(uint32_t o)
{
  uint32_t c = (o / 3u) * 2u;
  switch (o % 3u) {
    case 0:  return (uint8_t)fat_entry(c);
    case 1:  return (uint8_t)((fat_entry(c) >> 8) | ((fat_entry(c + 1u) & 0x0Fu) << 4));
    default: return (uint8_t)(fat_entry(c + 1u) >> 4);
  }
}

static void boot_sector(uint8_t *b)
{
  const uint32_t *uid = (const uint32_t *)UID_BASE;
  b[0] = 0xEB; b[1] = 0x3C; b[2] = 0x90;
  memcpy(&b[3], "MSDOS5.0", 8);
  put16(&b[11], MSC_BLOCK_SIZE);
  b[13] = 1;                                 /* sectors per cluster */
  put16(&b[14], 1);                          /* reserved sectors */
  b[16] = 2;                                 /* FATs */
  put16(&b[17], ROOT_ENTRIES);
  put16(&b[19], VDRIVE_BLOCKS);
  b[21] = 0xF8;
  put16(&b[22], SPF);
  put16(&b[24], 32);
  put16(&b[26], 2);
  b[36] = 0x80;
  b[38] = 0x29;
  put32(&b[39], uid[0] ^ uid[1] ^ uid[2]);
  memcpy(&b[43], "INKVAULT   ", 11);
  memcpy(&b[54], "FAT12   ", 8);
  b[510] = 0x55; b[511] = 0xAA;
}

static bool vault_sector(const layout_t *l, uint32_t ofs, uint8_t *buf)
{
  /* the entries changed since this layout: the medium is re-inserted in a moment, nothing is read meanwhile */
  if (!s.files_on || entry_gen() != s.shown_gen) return false;
  if (s.cache_id != l->id) {
    cache_drop();
    uint8_t type = 0;
    if (!vlog_exists(l->id, &type, NULL) || type != ENTRY_NOTE) return false;
    uint16_t len = 0;
    if (entry_field(l->id, FIELD_NOTES, cache, sizeof(cache), &len) != VLOG_OK) {
      cache_drop();
      return false;
    }
    s.cache_id = l->id;
    s.cache_len = len;
  }
  if (ofs < s.cache_len) {
    uint32_t n = s.cache_len - ofs;
    memcpy(buf, cache + ofs, n > MSC_BLOCK_SIZE ? MSC_BLOCK_SIZE : n);
  }
  return true;
}

static int ovl_find(uint32_t lba)
{
  for (unsigned i = 0; i < OVL_SLOTS; i++) {
    if (ovl_lba[i] == (uint16_t)(lba + 1u)) return (int)i;
  }
  return -1;
}

static void ovl_wipe(void)
{
  crypto_wipe(ovl, sizeof(ovl));
  memset(ovl_lba, 0, sizeof(ovl_lba));
  uint32_t w = in.writes, r = in.refused;
  crypto_wipe(&in, sizeof(in));
  in.writes = w;
  in.refused = r;
}

static bool rd(uint32_t lba, uint8_t *buf)
{
  if (lba >= VDRIVE_BLOCKS || vault_state() != VAULT_UNLOCKED || !s.inserted) return false;
  int o = ovl_find(lba);
  if (o >= 0) {
    memcpy(buf, ovl[o], MSC_BLOCK_SIZE);
    return true;
  }
  memset(buf, 0, MSC_BLOCK_SIZE);
  if (lba == 0u) {
    boot_sector(buf);
  } else if (lba < ROOT) {
    uint32_t o = ((lba - FAT1) % SPF) * MSC_BLOCK_SIZE;
    for (uint32_t i = 0; i < MSC_BLOCK_SIZE; i++) buf[i] = fat_byte(o + i);
  } else if (lba < DATA) {
    memcpy(buf, root + (lba - ROOT) * MSC_BLOCK_SIZE, MSC_BLOCK_SIZE);
  } else {
    uint32_t c = lba - DATA + 2u;
    for (uint8_t i = 0; i < s.nl; i++) {
      const layout_t *l = &s.lay[i];
      if (!l->clusters || c < l->first || c >= (uint32_t)l->first + l->clusters) continue;
      uint32_t ofs = (c - l->first) * MSC_BLOCK_SIZE;
      if (l->kind == K_VAULT) return vault_sector(l, ofs, buf);
      const char *src = l->kind == K_README ? readme : list;
      uint32_t n = l->size - ofs;
      memcpy(buf, src + ofs, n > MSC_BLOCK_SIZE ? MSC_BLOCK_SIZE : n);
      return true;
    }
  }
  return true;                               /* free clusters read as zeros */
}

/* The boot sector may change only in its state byte (37: Linux marks a mounted FAT "dirty" there). */
static bool boot_ok(const uint8_t *buf)
{
  uint8_t b[MSC_BLOCK_SIZE];
  memset(b, 0, sizeof(b));
  boot_sector(b);
  b[37] = buf[37];
  return memcmp(b, buf, MSC_BLOCK_SIZE) == 0;
}

static bool wr(uint32_t lba, const uint8_t *buf)
{
  if (lba >= VDRIVE_BLOCKS || vault_state() != VAULT_UNLOCKED || !s.inserted || s.reinsert ||
      (lba == 0u && !boot_ok(buf))) {
    in.refused++;
    return false;
  }
  int o = ovl_find(lba);
  for (unsigned i = 0; o < 0 && i < OVL_SLOTS; i++) {
    if (ovl_lba[i] == 0u) {
      o = (int)i;
      ovl_lba[i] = (uint16_t)(lba + 1u);
    }
  }
  if (o < 0) {                               /* more than the overlay holds: a file too big for the vault */
    in.full = true;
    in.refused++;
    return false;
  }
  memcpy(ovl[o], buf, MSC_BLOCK_SIZE);
  in.dirty = true;
  in.wr_ms = HAL_GetTick();
  in.writes++;
  return true;
}

static const msc_disk_t disk = { VDRIVE_BLOCKS, rd, wr };

/* ------------------------------------------------------------------ */
/* A file the computer wrote                                           */

static uint8_t fat_byte_now(uint32_t o)
{
  int i = ovl_find(FAT1 + o / MSC_BLOCK_SIZE);
  return i >= 0 ? ovl[i][o % MSC_BLOCK_SIZE] : fat_byte(o);
}

static uint16_t fat_get(uint32_t c)
{
  uint32_t o = c + c / 2u;
  uint16_t v = (uint16_t)(fat_byte_now(o) | (uint16_t)fat_byte_now(o + 1u) << 8);
  return (c & 1u) ? (uint16_t)(v >> 4) : (uint16_t)(v & 0xFFFu);
}

/* Follows the chain of `first` for `size` bytes; every data sector must be one the computer wrote. Copies
 * into out (max bytes) when out is given. */
static bool chain(uint16_t first, uint32_t size, uint8_t *out, uint32_t max)
{
  uint32_t c = first, n = (size + MSC_BLOCK_SIZE - 1u) / MSC_BLOCK_SIZE;
  for (uint32_t k = 0; k < n; k++) {
    if (c < 2u || c >= CLUSTERS + 2u) return false;
    int i = ovl_find(DATA + c - 2u);
    if (i < 0) return false;
    if (out) {
      uint32_t ofs = k * MSC_BLOCK_SIZE, left = size - ofs;
      if (ofs + (left > MSC_BLOCK_SIZE ? MSC_BLOCK_SIZE : left) > max) return false;
      memcpy(out + ofs, ovl[i], left > MSC_BLOCK_SIZE ? MSC_BLOCK_SIZE : left);
    }
    uint16_t next = fat_get(c);
    if (k + 1u == n) return next >= 0xFF8u;
    c = next;
  }
  return false;
}

/* A name the vault keeps ("file:<name>" rules): other characters become '_'. */
static void clean_name(char *n)
{
  for (char *p = n; *p; p++) {
    if (!name_char(*p)) *p = '_';
  }
  if (n[0] == '.') n[0] = '_';
}

/* The written root directory sectors: the first new file (not one of the drive's own) whose data is complete. */
static void incoming_scan(void)
{
  char lfn[VDRIVE_NAME_MAX + 14];
  bool have_lfn = false;
  in.pending = in.too_big = false;
  for (uint32_t lba = ROOT; lba < DATA; lba++) {
    int i = ovl_find(lba);
    if (i < 0) {
      have_lfn = false;
      continue;
    }
    for (unsigned k = 0; k < MSC_BLOCK_SIZE / 32u; k++) {
      const uint8_t *e = &ovl[i][32u * k];
      if (e[0] == 0u) return;
      if (e[0] == 0xE5u) {
        have_lfn = false;
        continue;
      }
      if (e[11] == 0x0Fu) {                  /* long name piece: 13 UCS-2 characters, numbered from 1 */
        unsigned seq = e[0] & 0x1Fu;
        if (e[0] & 0x40u) {
          memset(lfn, 0, sizeof(lfn));
          have_lfn = true;
        }
        static const uint8_t pos[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
        for (unsigned j = 0; have_lfn && seq >= 1u && j < 13u; j++) {
          unsigned at = (seq - 1u) * 13u + j;
          uint16_t ch = (uint16_t)(e[pos[j]] | (uint16_t)e[pos[j] + 1u] << 8);
          if (at >= sizeof(lfn) - 1u || ch == 0xFFFFu) continue;
          lfn[at] = (char)(ch == 0u ? '\0' : (ch < 0x80u ? ch : '_'));
        }
        continue;
      }
      bool use_lfn = have_lfn;
      have_lfn = false;
      if (e[11] & 0x1Eu) continue;           /* hidden, system, volume label, directory */
      if (e[0] == '.' || (use_lfn && lfn[0] == '.')) continue;   /* "._name" and other dot files of macOS */
      uint16_t first = (uint16_t)(e[26] | (uint16_t)e[27] << 8);
      uint32_t size = (uint32_t)e[28] | (uint32_t)e[29] << 8 | (uint32_t)e[30] << 16 | (uint32_t)e[31] << 24;
      if (first < 2u || size == 0u || fat_entry(first) != 0u) continue;   /* empty, or one of the drive's own */
      char name[VDRIVE_NAME_MAX + 1];
      if (use_lfn && lfn[0]) {
        lfn[VDRIVE_NAME_MAX] = '\0';                       /* longer names are cut */
        memcpy(name, lfn, VDRIVE_NAME_MAX + 1u);
      } else {                               /* 8.3: "NAME    EXT" -> "NAME.EXT" */
        unsigned b = 0;
        for (unsigned j = 0; j < 8u && e[j] != ' '; j++) name[b++] = (char)e[j];
        if (e[8] != ' ') name[b++] = '.';
        for (unsigned j = 8; j < 11u && e[j] != ' '; j++) name[b++] = (char)e[j];
        name[b] = '\0';
      }
      clean_name(name);
      if (size > ENTRY_NOTES_MAX) {
        in.too_big = true;
      } else if (!chain(first, size, NULL, 0)) {
        continue;                            /* not all of it written yet */
      }
      in.pending = true;
      in.first = first;
      in.size = size > 0xFFFFu ? 0xFFFFu : (uint16_t)size;
      memcpy(in.name, name, sizeof(in.name));
      return;
    }
  }
}

static void eject(void);

/* The computer's view is dropped: eject now, insert again once it noticed (as after a change). */
static void reinsert_now(void)
{
  eject();
  s.reinsert = true;
  s.seen = false;
  s.eject_ms = s.last_eject = HAL_GetTick();
  s.eject_seen = usb_msc_no_medium_answers();
  s.last_seen = s.last_insert = 0;
  s.ejects++;
}

bool vdrive_incoming(char name[VDRIVE_NAME_MAX + 1], uint16_t *size, bool *too_big)
{
  if (!in.pending || vault_state() != VAULT_UNLOCKED) return false;
  memcpy(name, in.name, VDRIVE_NAME_MAX + 1);
  *size = in.size;
  *too_big = in.too_big || in.full;
  return true;
}

void vdrive_incoming_drop(void)
{
  if (!in.pending && !in.dirty && ovl_lba[0] == 0u) return;
  reinsert_now();                            /* eject() wipes what was written */
}

vlog_result_t vdrive_incoming_save(uint16_t *id)
{
  *id = 0;
  if (!in.pending || in.too_big || in.full || vault_state() != VAULT_UNLOCKED) return VLOG_ERR_TOO_BIG;
  cache_drop();
  vlog_result_t r = VLOG_ERR_NOT_FOUND;
  if (chain(in.first, in.size, cache, sizeof(cache))) {
    char url[5 + VDRIVE_NAME_MAX + 1];
    snprintf(url, sizeof(url), "file:%s", in.name);
    entry_field_desc_t f[3] = { { FIELD_TITLE, (uint16_t)(strlen(in.name) > 24u ? 24u : strlen(in.name)), in.name },
                                { FIELD_URL, (uint16_t)strlen(url), url },
                                { FIELD_NOTES, in.size, cache } };
    r = entry_write(id, ENTRY_NOTE, f, 3);
  }
  cache_drop();
  reinsert_now();
  return r;
}

void vdrive_write_stats(uint32_t *writes, uint32_t *refused, uint32_t *slots)
{
  uint32_t n = 0;
  for (unsigned i = 0; i < OVL_SLOTS; i++) n += ovl_lba[i] != 0u;
  *writes = in.writes;
  *refused = in.refused;
  *slots = n;
}

/* ------------------------------------------------------------------ */
/* Presence                                                             */

static void wipe(void)
{
  cache_drop();
  crypto_wipe(root, sizeof(root));
  crypto_wipe(list, sizeof(list));
  crypto_wipe(found, sizeof(found));
  crypto_wipe(scan_found, sizeof(scan_found));
  s.n = s.dup = 0;
  s.nl = 0;
  s.have = s.scanning = false;
}

static void eject(void)
{
  usb_msc_set_present(false);
  s.inserted = false;
  cache_drop();
  ovl_wipe();
}

static void insert(void)
{
  layout();
  s.inserted = true;
  usb_msc_set_present(true);                 /* raises UNIT ATTENTION: the computer reads it (again) */
}

const msc_disk_t *vdrive_init(void)
{
  memset(&s, 0, sizeof(s));
  wipe();
  ovl_wipe();
  usb_msc_set_write_protect(false);          /* writes stay in RAM until the owner saves a file (vdrive_incoming) */
  return &disk;
}

void vdrive_poll(void)
{
  if (vault_state() != VAULT_UNLOCKED) {
    s.hidden = false;                        /* the console override and the owner's allow end with the session */
    s.files_on = false;
    s.reinsert = false;
    if (s.inserted || usb_msc_present()) eject();
    if (s.have || s.scanning || s.list_len) {
      wipe();
      s.list_len = 0;
    }
    return;
  }
  if (s.hidden) return;
  uint32_t gen = entry_gen();
  if (s.scanning && s.scan_gen != gen) scan_begin(gen);           /* changed meanwhile: from the start */
  if (!s.scanning && (!s.have || s.have_gen != gen)) scan_begin(gen);
  if (s.scanning && !scan_step(SCAN_SLICE_US)) return;
  if (s.reinsert) {                          /* re-insert: the computer saw the medium go */
    uint32_t now = HAL_GetTick();
    if (!s.seen && usb_msc_no_medium_answers() != s.eject_seen) {
      s.seen = true;
      s.seen_ms = now;
      s.last_seen = now - s.eject_ms + 1u;
    }
    bool settled = s.seen && (now - s.seen_ms) >= REINSERT_SETTLE_MS;
    if (!settled && (now - s.eject_ms) < REINSERT_MAX_MS) return;
    s.reinsert = false;
    s.last_insert = now - s.eject_ms + 1u;
    insert();
    return;
  }
  if (!s.inserted) {
    s.plain_inserts++;
    insert();
    return;
  }
  if (in.dirty && (HAL_GetTick() - in.wr_ms) >= INCOMING_QUIET_MS) {   /* the computer stopped writing: a new file? */
    in.dirty = false;
    incoming_scan();
  }
  if (in.pending) return;                    /* the owner decides first (save or drop re-inserts) */
  /* what the computer has differs from the vault now: the file list, or (files shown) any entry */
  if (s.have_sum != s.shown_sum || s.files_on != s.shown_files || (s.files_on && s.have_gen != s.shown_gen)) {
    eject();
    s.reinsert = true;
    s.seen = false;
    s.eject_ms = s.last_eject = HAL_GetTick();
    s.eject_seen = usb_msc_no_medium_answers();
    s.last_seen = s.last_insert = 0;
    s.ejects++;
  }
}

/* Called first thing in vault_lock(): the computer loses the medium before the keys are wiped. */
void vault_lock_hook(void)
{
  eject();
  wipe();
  s.files_on = false;
}

void vdrive_files_show(void)
{
  if (vault_state() == VAULT_UNLOCKED) s.files_on = true;   /* vdrive_poll re-inserts the medium */
}

void vdrive_files_hide(void)
{
  s.files_on = false;
  cache_drop();
}

bool vdrive_files_shown(void)
{
  return s.files_on;
}

int vdrive_file_count(void)
{
  return s.have ? (int)s.n : -1;
}

bool vdrive_file(uint8_t i, uint16_t *id, uint16_t *size, char name[VDRIVE_NAME_MAX + 1u])
{
  if (!s.have || i >= s.n) return false;
  *id = found[i].id;
  *size = found[i].size;
  memcpy(name, found[i].name, VDRIVE_NAME_MAX + 1u);
  return true;
}

void vdrive_hide(void)
{
  s.hidden = true;
  eject();
}

bool vdrive_show(void)
{
  if (vault_state() != VAULT_UNLOCKED) return false;
  s.hidden = false;
  return true;
}

const char *vdrive_state(void)
{
  if (vault_state() != VAULT_UNLOCKED) return "hidden: vault locked";
  if (s.hidden) return "hidden: console eject";
  if (!s.inserted) return s.scanning ? "scanning the vault" : "re-inserting";
  return s.files_on ? "shown, vault files shown" : "shown, vault files hidden";
}

bool vdrive_read_test(uint32_t lba, uint8_t buf[512], uint32_t *us)
{
  uint32_t c0 = cycles_now();
  bool ok = rd(lba, buf);
  *us = (cycles_now() - c0) / (SystemCoreClock / 1000000u);
  return ok;
}

void vdrive_reinsert_times(uint32_t t[6])
{
  t[0] = s.ejects ? HAL_GetTick() - s.last_eject : 0u;
  t[1] = s.last_seen;
  t[2] = s.last_insert;
  t[3] = s.ejects;
  t[4] = s.plain_inserts;
  t[5] = s.reinsert;
}

void vdrive_gens(uint32_t *now, uint32_t *shown, uint32_t *have)
{
  *now = entry_gen();
  *shown = s.shown_gen;
  *have = s.have_gen;
}
