/* Update mode: receives a signed image over the USB serial port and writes it (see boot_image.h).
 *
 * Protocol (lines end with \n; the host waits for every answer):
 *   INFO          -> "IVBOOT <version> <dev|release> keys=<id>,<id> slot=<bytes> installed=<x.y.z|none>
 *                     valid=<0|1> key=<index|-> uid=<24 hex>"
 *   WRITE <bytes> -> "OK" (or "ERR <reason>"); then the update file in pieces of 1024 bytes (the last one
 *                    shorter), each answered "OK <bytes so far>", "ERR <reason>" (the transfer ends there) or,
 *                    after the last piece, "DONE <x.y.z>" and a restart into the new firmware.
 *   BOOT          -> "OK", restart (the application starts if it is valid).
 * Nothing is erased before the manifest's signature is good; each page is checked against its hash
 * before it is written; the manifest is written last. */
#include "boot.h"

#include <string.h>

#include "stm32_hal.h"

#define CHUNK        1024u
#define IDLE_BOOT_MS (5u * 60u * 1000u)   /* untouched update mode with a valid image: start it */
#define DATA_GAP_MS  3000u                 /* a transfer that stops for this long is abandoned */

typedef enum { ST_LINE, ST_DATA } state_t;

static state_t st;
static char line[80];
static size_t line_len;
static uint32_t total, got, chunk_got;
static iv_manifest_t man;                  /* the incoming manifest */
static uint8_t page[IV_PAGE_SIZE];
static uint32_t page_fill, page_idx;
static bool erased_any;                    /* the installed image is gone */
static uint32_t last_activity;

/* small text helpers (no printf: it would pull in the heap) */
static char *put(char *d, const char *s)
{
  while (*s) *d++ = *s++;
  *d = '\0';
  return d;
}

static char *put_u(char *d, unsigned long v)
{
  char t[12];
  int n = 0;
  do { t[n++] = (char)('0' + v % 10u); v /= 10u; } while (v);
  while (n) *d++ = t[--n];
  *d = '\0';
  return d;
}

static char *put_hex(char *d, const uint8_t *b, int n)
{
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < n; i++) {
    *d++ = hex[b[i] >> 4];
    *d++ = hex[b[i] & 15u];
  }
  *d = '\0';
  return d;
}

static void reply(const char *s)
{
  busb_write(s, strlen(s));
  busb_write("\n", 1);
}

static char *put_version(char *d, uint32_t v)
{
  d = put_u(d, v >> 24);
  d = put(d, ".");
  d = put_u(d, (v >> 16) & 0xFFu);
  d = put(d, ".");
  return put_u(d, (v >> 8) & 0xFFu);
}

static char *put_key(char *d, const uint8_t *pub)
{
  uint8_t h[32];
  if (!bv_sha256(pub, 65u, h)) memset(h, 0, sizeof(h));
  return put_hex(d, h, 8);
}

static void cmd_info(void)
{
  char buf[200], *d = buf;
  int key = -1;
  bool valid = bv_installed(&key);
  const iv_manifest_t *m = (const iv_manifest_t *)IV_MAN_ADDR;
  d = put(d, "IVBOOT ");
  d = put_u(d, BOOT_VERSION);
  d = put(d, boot_is_dev() ? " dev keys=" : " release keys=");
  d = put_key(d, bv_key(0));
  if (bv_key(1)) { d = put(d, ","); d = put_key(d, bv_key(1)); }
  d = put(d, " slot=");
  d = put_u(d, IV_APP_MAX);
  d = put(d, " installed=");
  d = valid ? put_version(d, m->version) : put(d, "none");
  d = put(d, " floor=");
  uint32_t fl = floor_get();
  d = fl ? put_version(d, fl) : put(d, "none");
  d = put(d, valid ? " valid=1 key=" : " valid=0 key=");
  d = key >= 0 ? put_u(d, (unsigned long)key) : put(d, "-");
  d = put(d, " uid=");
  const volatile uint32_t *uid = (const volatile uint32_t *)UID_BASE;   /* 32-bit reads only */
  for (int i = 0; i < 3; i++) {
    uint32_t w = uid[i];
    uint8_t b[4] = { (uint8_t)(w >> 24), (uint8_t)(w >> 16), (uint8_t)(w >> 8), (uint8_t)w };
    d = put_hex(d, b, 4);
  }
  reply(buf);
}

static void fail(const char *why)
{
  char buf[96];
  put(put(buf, "ERR "), why);
  reply(buf);
  boot_led(1, 0);
  st = ST_LINE;
  line_len = 0;
}

static const char *check_manifest(void)
{
  int k = -1;
  const char *why = bv_manifest(&man, &k);
  if (why) return why;
  if (man.image_size != total - IV_MAN_SIZE) return "size differs from the manifest";
  /* no downgrade below a valid installed image or the recorded floor (a development bootloader allows it) */
  int ik;
  const iv_manifest_t *old = (const iv_manifest_t *)IV_MAN_ADDR;
  if (!boot_is_dev() && bv_installed(&ik) && man.version < old->version) return "older than the installed firmware";
  if (!boot_is_dev() && man.version < floor_get()) return "older than the version floor";
  return NULL;
}

static const char *write_page(void)
{
  uint8_t h[32];
  if (!bv_sha256(page, page_fill, h) || memcmp(h, man.page_sha256[page_idx], 32u) != 0) return "page hash differs";
  uint32_t addr = IV_APP_ADDR + page_idx * IV_PAGE_SIZE;
  uint32_t n = (page_fill + 15u) & ~15u;
  memset(page + page_fill, 0xFF, n - page_fill);
  if (!bf_erase(addr)) return "erase failed";
  if (!bf_program(addr, page, n)) return "write failed";
  page_idx++;
  page_fill = 0;
  return NULL;
}

static const char *finish(void)
{
  uint8_t h[32];
  if (!bv_sha256((const void *)IV_APP_ADDR, man.image_size, h) || memcmp(h, man.image_sha256, 32u) != 0) {
    return "image hash differs after writing";
  }
  /* release bootloader: this version is the new floor, recorded before the manifest makes the image valid, so a
   * cut-off update after this one cannot go back below it */
  if (!floor_raise(man.version)) return "version floor write failed";
  if (!bf_program(IV_MAN_ADDR, &man, sizeof(man))) return "manifest write failed";
  int k;
  if (!bv_installed(&k)) return "check after writing failed";
  return NULL;
}

/* One piece of the update file. NULL = good. */
static const char *feed(const uint8_t *p, uint32_t n)
{
  while (n > 0u) {
    if (got < IV_MAN_SIZE) {
      uint32_t k = IV_MAN_SIZE - got < n ? IV_MAN_SIZE - got : n;
      memcpy((uint8_t *)&man + got, p, k);
      got += k; p += k; n -= k;
      if (got == IV_MAN_SIZE) {
        const char *why = check_manifest();
        if (why) return why;
        if (!bf_erase(IV_MAN_ADDR)) return "erase failed";   /* from here on the old image is invalid */
        erased_any = true;
        page_idx = 0;
        page_fill = 0;
      }
      continue;
    }
    uint32_t k = IV_PAGE_SIZE - page_fill < n ? IV_PAGE_SIZE - page_fill : n;
    memcpy(page + page_fill, p, k);
    page_fill += k; got += k; p += k; n -= k;
    if (page_fill == IV_PAGE_SIZE || got == total) {
      const char *why = write_page();
      if (why) return why;
    }
  }
  return NULL;
}

static void on_chunk(const uint8_t *data, uint32_t n)
{
  const char *why = feed(data, n);
  if (why) { fail(why); return; }
  if (got < total) {
    char buf[24];
    put_u(put(buf, "OK "), got);
    reply(buf);
    return;
  }
  why = finish();
  if (why) { fail(why); return; }
  char buf[32];
  put_version(put(buf, "DONE "), man.version);
  reply(buf);
  boot_led(0, 0);
  uint32_t t0 = boot_ms();
  while (boot_ms() - t0 < 300u) busb_poll();             /* let the answer go out */
  boot_reset();
}

/* s starts with the literal p; returns what follows, or NULL. (No libc: strcmp / strtoul cost the bootloader
 * a kilobyte, and it has to stay inside one write-protection group, docs/HARDENING.md section 4.) */
static const char *after(const char *s, const char *p)
{
  while (*p != '\0') {
    if (*s++ != *p++) return NULL;
  }
  return s;
}

/* Decimal digits only, the whole rest of the line, at most 9 digits (the size limit is far below that). */
static bool parse_dec(const char *s, uint32_t *out)
{
  uint32_t n = 0;
  int k = 0;
  for (; *s != '\0'; s++, k++) {
    if (*s < '0' || *s > '9' || k >= 9) return false;
    n = n * 10u + (uint32_t)(*s - '0');
  }
  *out = n;
  return k > 0;
}

static void on_line(char *s)
{
  const char *arg = after(s, "WRITE ");
  const char *rest;
  if ((rest = after(s, "INFO")) != NULL && *rest == '\0') {
    cmd_info();
  } else if (arg != NULL) {
    uint32_t n = 0;
    if (!parse_dec(arg, &n) || n <= IV_MAN_SIZE || n > IV_MAN_SIZE + IV_APP_MAX) { fail("size"); return; }
    total = n;
    got = 0;
    chunk_got = 0;
    st = ST_DATA;
    boot_led(0, 1);
    reply("OK");
  } else if ((rest = after(s, "BOOT")) != NULL && *rest == '\0') {
    reply("OK");
    uint32_t t0 = boot_ms();
    while (boot_ms() - t0 < 300u) busb_poll();
    boot_reset();
  } else if (s[0] != '\0') {
    fail("unknown command");
  }
}

void update_mode(bool requested)
{
  (void)requested;
  static uint8_t chunk[CHUNK];
  uint8_t pkt[64];
  if (!busb_start()) {
    boot_led(1, 0);
    for (;;) { }
  }
  last_activity = boot_ms();
  uint32_t blink = boot_ms();
  for (;;) {
    size_t n = busb_read(pkt, sizeof(pkt));
    bool reopened = busb_line_changed();
    if (st == ST_DATA && (reopened || (n == 0u && boot_ms() - last_activity > DATA_GAP_MS))) {
      st = ST_LINE;                                       /* the host went away mid-transfer: start over */
      line_len = 0;
      chunk_got = 0;
      boot_led(1, 0);
    }
    if (n > 0u) last_activity = boot_ms();
    for (size_t i = 0; i < n; i++) {
      if (st == ST_DATA) {
        chunk[chunk_got++] = pkt[i];
        if (chunk_got == CHUNK || got + chunk_got == total) {
          uint32_t c = chunk_got;
          chunk_got = 0;
          on_chunk(chunk, c);
          if (st != ST_DATA) break;                       /* error: the rest of the packet is dropped */
        }
      } else {
        char c = (char)pkt[i];
        if (c == '\r') continue;
        if (c == '\n') {
          line[line_len] = '\0';
          line_len = 0;
          on_line(line);
        } else if (line_len < sizeof(line) - 1u) {
          line[line_len++] = c;
        }
      }
    }
    if (st == ST_LINE && boot_ms() - blink > 500u) {      /* blue blinks: waiting for an update */
      blink = boot_ms();
      static int on;
      on ^= 1;
      boot_led(-1, on);
    }
    if (!erased_any && st == ST_LINE && boot_ms() - last_activity > IDLE_BOOT_MS) {
      int k;
      if (bv_installed(&k)) boot_reset();                 /* nobody came: start the installed firmware */
      last_activity = boot_ms();
    }
  }
}
