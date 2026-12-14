/* Host tests of the vault drive (app/vdrive.c): the generated FAT12 volume, read back through its block
 * callback with a small FAT reader (8.3 + long names, cluster chains), against a fake vault.
 *
 * Fakes: usb_msc_set_present / usb_msc_present, vault_state (set by the test), crypto_wipe, the record log
 * (vlog_next / vlog_exists / vlog_get_stats) and entries (entry_fields / entry_field) over a small table,
 * HAL_GetTick and cycles_now (advanced by the test). */
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "vault.h"
#include "vdrive.h"
#include "version.h"
#include "vlog.h"

static int failures, checks;

#define CHECK(cond, msg) do { checks++; if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); failures++; } } while (0)

void vault_lock_hook(void);

/* ---- fakes --------------------------------------------------------------- */

uint32_t test_uid[3] = { 0x11223344u, 0x55667788u, 0x0A0B0C0Du };
uint32_t SystemCoreClock = 1000000u;          /* 1 cycle = 1 us */
static uint32_t now_ms, now_cycles;
uint32_t HAL_GetTick(void) { return now_ms; }
uint32_t cycles_now(void) { return now_cycles += 700u; }   /* every read costs 0.7 ms: scans take slices */

static bool present;
static uint32_t inserts, ejects;
void usb_msc_set_present(bool p)
{
  if (p) inserts++;
  else ejects++;
  present = p;
}
bool usb_msc_present(void) { return present; }
static uint32_t no_medium;                     /* the computer's polls answered "no medium" */
uint32_t usb_msc_no_medium_answers(void) { return no_medium; }

static bool wp = true;
void usb_msc_set_write_protect(bool w) { wp = w; }

static vault_state_t fake_state = VAULT_LOCKED;
vault_state_t vault_state(void) { return fake_state; }

void crypto_wipe(void *p, size_t len)
{
  volatile uint8_t *v = p;
  while (len--) *v++ = 0;
}

typedef struct {
  uint16_t id;
  uint8_t type;
  const char *url;
  const char *notes;
  uint16_t notes_len;
} fake_entry_t;

#define MAXE 40
static fake_entry_t ents[MAXE];
static unsigned nents;
static uint32_t gen = 1;
static uint32_t notes_reads;

static fake_entry_t *find(uint16_t id)
{
  for (unsigned i = 0; i < nents; i++) if (ents[i].id == id) return &ents[i];
  return NULL;
}

static void add(uint16_t id, uint8_t type, const char *url, const char *notes, uint16_t len)
{
  ents[nents++] = (fake_entry_t){ id, type, url, notes, len };
  gen++;
}

uint16_t vlog_next(uint16_t after)
{
  uint16_t best = 0;
  for (unsigned i = 0; i < nents; i++) if (ents[i].id > after && (best == 0u || ents[i].id < best)) best = ents[i].id;
  return best;
}

bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len)
{
  fake_entry_t *e = find(id);
  if (!e) return false;
  if (type) *type = e->type;
  if (len) *len = 100;
  return true;
}

void vlog_get_stats(vlog_stats_t *st)
{
  memset(st, 0, sizeof(*st));
  st->entry_gen = gen;
}

static void give(const void *src, uint16_t n, void *out, uint16_t max, uint16_t *len, bool *cut)
{
  if (cut) *cut = false;
  if (out == NULL && max == 0u) {
    *len = n ? 1u : 0u;
    return;
  }
  if (n > max) {
    n = max;
    if (cut) *cut = true;
  }
  memcpy(out, src, n);
  *len = n;
}

vlog_result_t entry_fields(uint16_t id, entry_want_t *want, uint32_t count)
{
  fake_entry_t *e = find(id);
  if (!e) return VLOG_ERR_NOT_FOUND;
  for (uint32_t i = 0; i < count; i++) {
    want[i].len = 0;
    want[i].cut = false;
    if (want[i].tag == FIELD_URL && e->url) give(e->url, (uint16_t)strlen(e->url), want[i].out, want[i].max, &want[i].len, &want[i].cut);
    if (want[i].tag == FIELD_NOTES && e->notes) give(e->notes, e->notes_len, want[i].out, want[i].max, &want[i].len, &want[i].cut);
  }
  return VLOG_OK;
}

vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len)
{
  fake_entry_t *e = find(id);
  *len = 0;
  if (!e) return VLOG_ERR_NOT_FOUND;
  if (tag == FIELD_NOTES && e->notes) {
    notes_reads++;
    give(e->notes, e->notes_len, out, max, len, NULL);
  }
  return VLOG_OK;
}

/* entry_write: a new note made from a file the computer wrote */
static char saved_title[64], saved_url[64], saved_notes[4096];
static uint16_t saved_len;
static unsigned writes;
vlog_result_t entry_write(uint16_t *id, entry_type_t type, const entry_field_desc_t *fields, uint32_t count)
{
  if (type != ENTRY_NOTE) return VLOG_ERR_NOT_FOUND;
  for (uint32_t i = 0; i < count; i++) {
    if (fields[i].tag == FIELD_TITLE) snprintf(saved_title, sizeof(saved_title), "%.*s", fields[i].len, (const char *)fields[i].data);
    if (fields[i].tag == FIELD_URL) snprintf(saved_url, sizeof(saved_url), "%.*s", fields[i].len, (const char *)fields[i].data);
    if (fields[i].tag == FIELD_NOTES) {
      memcpy(saved_notes, fields[i].data, fields[i].len);
      saved_len = fields[i].len;
    }
  }
  writes++;
  *id = 40;
  add(40, ENTRY_NOTE, saved_url, saved_notes, saved_len);
  return VLOG_OK;
}

/* ---- a small FAT12 reader ------------------------------------------------- */

static const msc_disk_t *dev;

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) | ((uint32_t)get16(p + 2) << 16); }

typedef struct {
  char sfn[12];
  char lfn[64];
  uint8_t attr;
  uint16_t cluster;
  uint32_t size;
} dirent_t;

static struct {
  uint16_t spf, root_entries, data, total;
  uint8_t fat[6 * 512];
} fs;

static bool mount(void)
{
  uint8_t b[512];
  if (!dev->read(0, b) || b[510] != 0x55 || b[511] != 0xAA) return false;
  fs.spf = get16(&b[22]);
  fs.root_entries = get16(&b[17]);
  fs.total = get16(&b[19]);
  fs.data = (uint16_t)(1u + 2u * fs.spf + fs.root_entries * 32u / 512u);
  if (fs.spf > 6u) return false;
  for (uint16_t i = 0; i < fs.spf; i++) {
    uint8_t c[512];
    if (!dev->read(1u + i, fs.fat + 512u * i) || !dev->read(1u + fs.spf + i, c)) return false;
    if (memcmp(c, fs.fat + 512u * i, 512) != 0) return false;            /* both FATs equal */
  }
  return true;
}

static uint16_t fat_next(uint16_t c)
{
  uint32_t o = c + c / 2u;
  uint16_t v = get16(&fs.fat[o]);
  return (c & 1u) ? (uint16_t)(v >> 4) : (uint16_t)(v & 0xFFFu);
}

static unsigned list_root(dirent_t *out, unsigned max)
{
  unsigned n = 0;
  char lfn[64] = "";
  for (uint16_t s = 0; s < fs.root_entries * 32u / 512u; s++) {
    uint8_t b[512];
    if (!dev->read(1u + 2u * fs.spf + s, b)) return n;
    for (unsigned k = 0; k < 16u; k++) {
      const uint8_t *e = b + 32u * k;
      if (e[0] == 0) return n;
      if (e[11] == 0x0F) {
        static const uint8_t ofs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
        unsigned seq = e[0] & 0x1Fu;
        if (e[0] & 0x40u) memset(lfn, 0, sizeof(lfn));
        for (unsigned j = 0; j < 13u; j++) {
          uint16_t ch = get16(&e[ofs[j]]);
          unsigned pos = (seq - 1u) * 13u + j;
          if (ch != 0x0000u && ch != 0xFFFFu && pos < sizeof(lfn) - 1u) lfn[pos] = (char)ch;
        }
        continue;
      }
      if (n < max) {
        memcpy(out[n].sfn, e, 11);
        out[n].sfn[11] = '\0';
        memcpy(out[n].lfn, lfn, sizeof(lfn));
        out[n].attr = e[11];
        out[n].cluster = get16(&e[26]);
        out[n].size = get32(&e[28]);
        n++;
      }
      memset(lfn, 0, sizeof(lfn));
    }
  }
  return n;
}

/* The file's content through its cluster chain; false on a read error or a broken chain. */
static bool read_file(const dirent_t *d, char *out, uint32_t max)
{
  uint32_t got = 0;
  uint16_t c = d->cluster;
  while (got < d->size) {
    if (c < 2u || c >= 0xFF8u) return false;
    uint8_t b[512];
    if (!dev->read(fs.data + c - 2u, b)) return false;
    uint32_t n = d->size - got > 512u ? 512u : d->size - got;
    if (got + n > max) return false;
    memcpy(out + got, b, n);
    got += n;
    c = fat_next(c);
  }
  if (d->size && c < 0xFF8u) return false;                               /* the chain ends with the file */
  out[got] = '\0';
  return true;
}

static const dirent_t *by_name(const dirent_t *d, unsigned n, const char *name)
{
  for (unsigned i = 0; i < n; i++) if (strcmp(d[i].lfn[0] ? d[i].lfn : d[i].sfn, name) == 0) return &d[i];
  return NULL;
}

static bool host_polls = true;                 /* the computer asks for the medium every 2 s */

static void run(unsigned polls)
{
  for (unsigned i = 0; i < polls; i++) {
    now_ms++;
    if (host_polls && !present && now_ms % 2000u == 0u) no_medium++;
    vdrive_poll();
  }
}

/* ---- a small FAT12 writer: what a computer does when a file is copied on ---- */

static void fat_set(uint16_t c, uint16_t v)
{
  uint32_t o = c + c / 2u;
  if (c & 1u) {
    fs.fat[o] = (uint8_t)((fs.fat[o] & 0x0Fu) | ((v & 0x0Fu) << 4));
    fs.fat[o + 1u] = (uint8_t)(v >> 4);
  } else {
    fs.fat[o] = (uint8_t)v;
    fs.fat[o + 1u] = (uint8_t)((fs.fat[o + 1u] & 0xF0u) | ((v >> 8) & 0x0Fu));
  }
}

/* Writes the data, both FATs, then the root directory with a long name entry; false if a write is refused. */
static bool copy_on(const char *lname, const char *sfn, uint8_t attr, const char *data, uint32_t size, uint16_t first)
{
  bool ok = true;
  uint32_t nc = (size + 511u) / 512u;
  for (uint32_t k = 0; k < nc; k++) {
    uint8_t b[512] = { 0 };
    uint32_t n = size - k * 512u > 512u ? 512u : size - k * 512u;
    memcpy(b, data + k * 512u, n);
    ok &= dev->write(fs.data + first + k - 2u, b);
    fat_set((uint16_t)(first + k), k + 1u == nc ? 0xFFFu : (uint16_t)(first + k + 1u));
  }
  for (uint16_t i = 0; i < fs.spf; i++) {
    ok &= dev->write(1u + i, fs.fat + 512u * i);
    ok &= dev->write(1u + fs.spf + i, fs.fat + 512u * i);
  }
  uint8_t r[512];
  uint32_t root = 1u + 2u * fs.spf;
  ok &= dev->read(root, r);
  unsigned k = 0;
  while (r[32u * k] != 0u) k++;
  uint8_t *e = &r[32u * k];
  memset(e, 0xFF, 32);                       /* one LFN piece, up to 13 characters */
  e[0] = 0x41;
  e[11] = 0x0F;
  e[12] = 0;
  e[13] = 0;
  e[26] = e[27] = 0;
  static const uint8_t ofs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
  size_t ln = strlen(lname);
  for (unsigned j = 0; j < 13u && j <= ln; j++) {
    e[ofs[j]] = j < ln ? (uint8_t)lname[j] : 0;
    e[ofs[j] + 1u] = 0;
  }
  e += 32;
  memset(e, 0, 32);
  memcpy(e, sfn, 11);
  e[11] = attr;
  e[26] = (uint8_t)first;
  e[27] = (uint8_t)(first >> 8);
  e[28] = (uint8_t)size;
  e[29] = (uint8_t)(size >> 8);
  ok &= dev->write(root, r);
  return ok;
}

/* ---- tests ---------------------------------------------------------------- */

static char big[3000];
static char text[4096];

int main(void)
{
  for (unsigned i = 0; i < sizeof(big); i++) big[i] = (char)('a' + i % 26u);
  dev = vdrive_init();
  uint8_t b[512];
  CHECK(dev->write != NULL && !wp && dev->block_count == VDRIVE_BLOCKS, "writable 1 MB device");

  run(5);
  CHECK(!present && !dev->read(0, b), "locked: no medium, reads refused");
  CHECK(strcmp(vdrive_state(), "hidden: vault locked") == 0, "locked: state text");

  /* entries: some vault files, and what must not become one */
  add(3, ENTRY_NOTE, "file:office.ovpn", big, 1500);
  add(5, ENTRY_PASSWORD, "file:pw.txt", "secret", 6);                    /* not a note */
  add(7, ENTRY_NOTE, "file:../etc", "x", 1);                             /* name not allowed */
  add(8, ENTRY_NOTE, "https://example.org", "note", 4);                  /* no file binding */
  add(9, ENTRY_NOTE, "file:Long-Name_of.the+file.conf", big, 3000);
  add(11, ENTRY_NOTE, "file:OFFICE.OVPN", "dup", 3);                     /* the same name again */
  add(12, ENTRY_NOTE, "file:empty.txt", "", 0);

  fake_state = VAULT_UNLOCKED;
  vdrive_poll();
  CHECK(!present && vdrive_file_count() == -1, "unlock: the scan runs in slices before the medium appears");
  run(30);
  CHECK(present && inserts == 1u, "unlock: inserted after the scan");
  CHECK(vdrive_file_count() == 3, "three vault files found (dup, password entry, bad name left out)");
  CHECK(mount(), "mounts: boot sector, two equal FATs");
  CHECK(dev->read(0, b) && memcmp(&b[54], "FAT12   ", 8) == 0 && get16(&b[19]) == VDRIVE_BLOCKS &&
        get32(&b[39]) == (test_uid[0] ^ test_uid[1] ^ test_uid[2]), "BPB: FAT12, size, serial from the UID");

  dirent_t d[32];
  unsigned n = list_root(d, 32);
  CHECK(n == 3u && d[0].attr == 0x08 && strcmp(d[0].sfn, "INKVAULT   ") == 0, "files hidden: label + 2 files");
  const dirent_t *rd = by_name(d, n, "README  TXT"), *fl = by_name(d, n, "FILES   TXT");
  CHECK(rd && rd->attr == 0x01 && read_file(rd, text, sizeof(text) - 1) && strstr(text, "(firmware v" FW_VERSION ")"),
        "README.TXT read-only, names the version");
  CHECK(fl && read_file(fl, text, sizeof(text) - 1) && strstr(text, "3 vault files, not shown") &&
        !strstr(text, "office"), "FILES.TXT: the count only while hidden");
  CHECK(strstr(text, "1 more left out"), "FILES.TXT: the duplicate is mentioned");

  /* the owner allows the files: ejected, then inserted with them */
  uint32_t ej = ejects;
  vdrive_files_show();
  run(2);
  CHECK(!present && ejects == ej + 1u, "show: the medium goes first");
  run(4000);                                    /* the poll at 2 s saw "no medium"; 3 s more for the unmount */
  CHECK(!present, "show: still away until the computer has had time to unmount the old volume");
  run(1100);
  CHECK(present && inserts == 2u, "show: inserted again after the pause");
  CHECK(mount(), "mounts again");
  n = list_root(d, 32);
  CHECK(n == 6u, "label, README, FILES and three vault files");
  const dirent_t *ov = by_name(d, n, "office.ovpn"), *lg = by_name(d, n, "Long-Name_of.the+file.conf"),
                 *em = by_name(d, n, "empty.txt");
  CHECK(ov && ov->size == 1500u && ov->attr == 0x01, "office.ovpn: long name, size, read-only");
  CHECK(ov && read_file(ov, text, sizeof(text) - 1) && memcmp(text, big, 1500) == 0, "office.ovpn content");
  CHECK(lg && lg->size == 3000u && read_file(lg, text, sizeof(text) - 1) && memcmp(text, big, 3000) == 0,
        "a 27-character long name over 3 entries, 6 clusters");
  CHECK(em && em->size == 0u && em->cluster == 0u, "empty file: no cluster");
  CHECK(ov && memcmp(ov->sfn, "OFFIC~00OVP", 11) == 0, "8.3 alias");
  CHECK(fl && read_file(by_name(d, n, "FILES   TXT"), text, sizeof(text) - 1) && strstr(text, "office.ovpn") &&
        strstr(text, "shown until the vault locks"), "FILES.TXT lists the names while shown");
  CHECK(ov && read_file(ov, text, sizeof(text) - 1), "office.ovpn again");
  uint32_t r0 = notes_reads;
  CHECK(ov && read_file(ov, text, sizeof(text) - 1) && notes_reads == r0, "reads of one file hit the one-file cache");

  /* an entry changes: nothing of the old layout is read, then the new state comes */
  ents[0].notes_len = 700;
  gen++;
  CHECK(ov && !read_file(ov, text, sizeof(text) - 1), "changed entries: vault file sectors refused");
  run(40 + 5100);
  CHECK(present && mount(), "re-inserted after the change");
  n = list_root(d, 32);
  ov = by_name(d, n, "office.ovpn");
  CHECK(ov && ov->size == 700u && read_file(ov, text, sizeof(text) - 1) && memcmp(text, big, 700) == 0,
        "the new content");

  /* a computer that does not poll for the medium: inserted again after the longest pause anyway */
  host_polls = false;
  vdrive_files_hide();
  run(40 + 5100);
  CHECK(!present, "no poll: still ejected after the usual pause");
  run(7000);
  CHECK(present, "no poll: inserted again after the longest pause");
  host_polls = true;
  vdrive_files_show();
  run(40 + 5100);

  /* hide again */
  vdrive_files_hide();
  run(40 + 5100);
  n = list_root(d, 32);
  CHECK(present && n == 3u, "hidden again: only README and FILES");

  /* lock: ejected before the keys go, everything forgotten; a new unlock starts hidden */
  vdrive_files_show();
  run(40 + 5100);
  vault_lock_hook();
  fake_state = VAULT_LOCKED;
  run(3);
  CHECK(!present && !dev->read(0, b) && !vdrive_files_shown(), "lock: ejected, reads refused, allow forgotten");
  fake_state = VAULT_UNLOCKED;
  run(40);
  CHECK(present && mount() && list_root(d, 32) == 3u, "next unlock: files hidden until allowed again");

  /* console eject / insert */
  vdrive_hide();
  run(5);
  CHECK(!present && strcmp(vdrive_state(), "hidden: console eject") == 0, "console eject");
  CHECK(vdrive_show(), "console insert");
  run(40);
  CHECK(present, "inserted again");

  /* the computer copies a file on: kept in RAM, read back, offered to the owner, saved as a vault file */
  char nm[VDRIVE_NAME_MAX + 1];
  uint16_t sz = 0;
  bool too_big = false;
  CHECK(dev->read(0, b), "boot sector");
  b[13] = 4;
  CHECK(!dev->write(0, b), "the boot sector's geometry is never changed");
  b[13] = 1;
  b[37] = 1;
  CHECK(dev->write(0, b) && dev->read(0, b) && b[37] == 1, "its state byte may change (Linux: mounted, dirty)");
  CHECK(mount() && list_root(d, 32) == 3u, "mounted, files hidden");
  CHECK(copy_on("wg0.conf", "WG0     CON", 0x20, big, 1200, 100), "a 1200-byte file written");
  CHECK(mount() && (n = list_root(d, 32)) == 4u, "the computer reads its own writes back");
  const dirent_t *wg = by_name(d, n, "wg0.conf");
  CHECK(wg && wg->size == 1200u && read_file(wg, text, sizeof(text) - 1) && memcmp(text, big, 1200) == 0,
        "the written content reads back");
  run(1000);
  CHECK(!vdrive_incoming(nm, &sz, &too_big), "not offered while the computer may still be writing");
  run(600);
  CHECK(vdrive_incoming(nm, &sz, &too_big) && strcmp(nm, "wg0.conf") == 0 && sz == 1200u && !too_big,
        "offered after a quiet 1.5 s: name and size");
  run(20000);
  CHECK(present, "the medium stays while the owner decides");
  uint16_t nid = 0;
  CHECK(vdrive_incoming_save(&nid) == VLOG_OK && nid == 40u && writes == 1u, "saved");
  CHECK(strcmp(saved_title, "wg0.conf") == 0 && strcmp(saved_url, "file:wg0.conf") == 0 && saved_len == 1200u &&
        memcmp(saved_notes, big, 1200) == 0, "a note bound to file:wg0.conf with the content");
  CHECK(!present && !vdrive_incoming(nm, &sz, &too_big), "re-inserted: the written sectors forgotten");
  vdrive_files_show();
  run(40 + 5100);
  CHECK(present && mount() && (n = list_root(d, 32)) == 7u, "back: label, README, FILES and four vault files");
  wg = by_name(d, n, "wg0.conf");
  CHECK(wg && wg->attr == 0x01 && read_file(wg, text, sizeof(text) - 1) && memcmp(text, big, 1200) == 0,
        "the new vault file, read-only, from the vault");

  /* too big; a hidden file; dropped */
  vdrive_files_hide();
  run(40 + 5100);
  CHECK(mount(), "mounted again");
  CHECK(copy_on("._wg0.conf", "_WG0    CON", 0x22, big, 300, 200), "a hidden dot file written");
  run(1600);
  CHECK(!vdrive_incoming(nm, &sz, &too_big), "hidden / dot files are not offered");
  static char huge[4000];
  memset(huge, 'z', sizeof(huge));
  CHECK(copy_on("big.bin", "BIG     BIN", 0x20, huge, 4000, 210), "a 4000-byte file written");
  run(1600);
  CHECK(vdrive_incoming(nm, &sz, &too_big) && too_big && sz == 4000u, "too big for a vault file: offered to drop");
  CHECK(vdrive_incoming_save(&nid) != VLOG_OK && writes == 1u, "a too big file is not saved");
  vdrive_incoming_drop();
  CHECK(!present && !vdrive_incoming(nm, &sz, &too_big), "dropped: re-inserted, forgotten");
  run(40 + 5100);
  CHECK(present && mount() && list_root(d, 32) == 3u, "nothing of it is left");

  /* the overlay fills: refused, then nothing is offered as a whole file; locked: refused */
  static char lots[24 * 512];
  memset(lots, 'q', sizeof(lots));
  CHECK(!copy_on("lots.bin", "LOTS    BIN", 0x20, lots, sizeof(lots), 300), "more sectors than the RAM holds: refused");
  run(1600);
  CHECK(!vdrive_incoming(nm, &sz, &too_big) || too_big, "an incomplete file is never offered for saving");
  vdrive_incoming_drop();
  run(40 + 5100);
  vault_lock_hook();
  fake_state = VAULT_LOCKED;
  run(3);
  CHECK(!dev->write(100, b), "locked: writes refused");

  printf("vdrive: %d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
