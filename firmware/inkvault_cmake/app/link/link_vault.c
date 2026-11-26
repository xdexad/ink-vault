/* Companion link, protocol v2: vault commands and on-device confirmation
 * (firmware/LINK_PROTOCOL.md "Vault commands").
 *
 * Rules:
 * - Everything here needs the vault unlocked on the device.
 * - The host first asks for a session (SESSION); the owner allows it on the
 *   device once. The session ends when the vault locks.
 * - The host can read titles, user names, URLs and TOTP parameters. It can
 *   never read passwords, TOTP secrets or notes: no command returns them.
 * - Every change (PUT, DELETE) and every large clock change is shown on the
 *   device and needs a hold of B4. The request is answered PENDING at once;
 *   the host polls (POLL) for the outcome, which stays readable until the
 *   next request.
 * - A pending request may carry secrets (a new password): it is kept in RAM
 *   only until it is executed, refused or cancelled, then wiped.
 * - Backup (v3): BACKUP is confirmed on the device, then the host reads the
 *   encrypted records (BACKUP_READ). RESTORE is confirmed and, unless the
 *   backup was made with this device's words, the owner enters the six words
 *   on the device; the host then sends the records twice (RESTORE_WRITE pass
 *   0 checks everything, pass 1 replaces the entries). See app/backup. */
#include "link_vault.h"

#include <stdio.h>
#include <string.h>

#include "backup.h"
#include "crypto.h"
#include "entries.h"
#include "main.h"
#include "otp.h"
#include "pwgen.h"
#include "rtc_clock.h"
#include "ui.h"
#include "vault.h"
#include "vlog.h"

#define CONFIRM_TIMEOUT_MS  60000u
#define WORDS_TIMEOUT_MS    600000u  /* restore: entering the six words */
#define KDF_SLICE_MS        25u      /* key derivation work per main-loop pass */
#define TIME_GRANT_MS       15000u   /* SET_TIME accepted after a confirmed request */
#define TIME_FREE_DELTA_S   300      /* smaller clock corrections need no confirmation */
#define MAX_FIELDS          16u
#define LIST_TITLE_MAX      48u

typedef enum { OP_NONE = 0, OP_SESSION, OP_PUT, OP_DELETE, OP_TIME, OP_BACKUP, OP_RESTORE } op_t;
typedef enum { RS_CONFIRM = 0, RS_WORDS, RS_KDF } restore_phase_t;
typedef enum { ST_IDLE = 0, ST_WAITING, ST_DONE } op_state_t;

static struct {
  bool session;
  op_t op;
  op_state_t state;
  uint8_t status;                     /* outcome (ST_DONE) */
  uint8_t result[BACKUP_HDR_LEN];
  uint16_t result_len;
  restore_phase_t phase;              /* OP_RESTORE */
  uint8_t kdf_shown;                  /* progress shown on the screen */
  bool export_noticed;                /* "backup saved" shown */
  uint8_t req[LINK_MAX_PAYLOAD];      /* the pending request (may hold secrets) */
  uint16_t req_len;
  uint32_t t0;
  uint32_t time_grant_ms;             /* != 0: SET_TIME allowed until then */
} s;

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }

static bool rng(void *buf, size_t len) { return crypto_random(buf, len); }

static bool unlocked(void) { return vault_key() != NULL; }

static uint8_t vlog_status(vlog_result_t r)
{
  switch (r) {
    case VLOG_OK:        return LINK_OK;
    case VLOG_ERR_LOCKED: return LINK_ERR_DENIED;
    case VLOG_ERR_NOT_FOUND: return LINK_ERR_NOT_FOUND;
    case VLOG_ERR_FULL:
    case VLOG_ERR_IDS:   return LINK_ERR_FULL;
    case VLOG_ERR_TOO_BIG: return LINK_ERR_VALUE;
    default:             return LINK_ERR_DEVICE;
  }
}

/* Field flags of LIST / GET: which fields an entry has. */
static uint8_t field_flags(uint32_t tags)
{
  uint8_t f = 0;
  if (tags & (1uL << FIELD_PASSWORD)) f |= LINK_EF_PASSWORD;
  if (tags & (1uL << FIELD_TOTP_SECRET)) f |= LINK_EF_TOTP;
  if (tags & (1uL << FIELD_USER)) f |= LINK_EF_USER;
  if (tags & (1uL << FIELD_URL)) f |= LINK_EF_URL;
  if (tags & (1uL << FIELD_NOTES)) f |= LINK_EF_NOTES;
  return f;
}

/* ------------------------------------------------------------------ */
/* Pending requests                                                    */

static void finish(uint8_t status, uint16_t id)
{
  crypto_wipe(s.req, sizeof(s.req));
  s.req_len = 0;
  s.status = status;
  put16(s.result, id);
  s.result_len = (status == LINK_OK && (s.op == OP_PUT || s.op == OP_DELETE)) ? 2u : 0u;
  s.state = ST_DONE;
}

static void finish_data(uint8_t status, const uint8_t *data, uint16_t len)
{
  finish(status, 0);
  if (status == LINK_OK && len <= sizeof(s.result)) {
    memcpy(s.result, data, len);
    s.result_len = len;
  }
}

static uint8_t start(op_t op, const uint8_t *p, uint16_t len, const char *head, const char *const lines[5])
{
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;
  if (!ui_link_ask(head, lines)) return LINK_ERR_BUSY;
  s.op = op;
  memcpy(s.req, p, len);
  s.req_len = len;
  s.t0 = HAL_GetTick();
  s.state = ST_WAITING;
  return LINK_PENDING;
}

/* ------------------------------------------------------------------ */
/* PUT                                                                 */

typedef struct {
  uint16_t id;
  uint8_t type;
  uint32_t count;
  entry_field_desc_t f[MAX_FIELDS];
  bool gen;                           /* LINK_FIELD_GEN_PASSWORD */
  uint32_t set_tags, del_tags;
} put_req_t;

static bool field_ok(uint8_t tag, const uint8_t *v, uint8_t len)
{
  if (len == 0u) return tag != FIELD_TITLE;          /* removing a field; a title is required */
  switch (tag) {
    case FIELD_TITLE:       return len <= 64u;
    case FIELD_USER:
    case FIELD_PASSWORD:
    case FIELD_URL:
    case FIELD_NOTES:
    case FIELD_AUTOTYPE:    return true;
    case FIELD_TOTP_SECRET: return len >= 10u && len <= OTP_SECRET_MAX;
    case FIELD_TOTP_DIGITS: return len == 1u && v[0] >= 6u && v[0] <= 8u;
    case FIELD_TOTP_PERIOD: return len == 2u && get16(v) >= 10u && get16(v) <= 300u;
    case FIELD_TOTP_ALGO:   return len == 1u && v[0] <= OTP_SHA512;
    default:                return false;
  }
}

/* Request: id u16, type u8, then fields [tag u8][len u8][value]. */
static uint8_t parse_put(const uint8_t *p, uint16_t len, put_req_t *r)
{
  memset(r, 0, sizeof(*r));
  if (len < 3u) return LINK_ERR_LENGTH;
  r->id = get16(p);
  r->type = p[2];
  if (r->type > ENTRY_NOTE) return LINK_ERR_VALUE;
  for (uint16_t i = 3; i < len;) {
    if (i + 2u > len) return LINK_ERR_LENGTH;
    uint8_t tag = p[i], l = p[i + 1];
    if (i + 2u + l > len) return LINK_ERR_LENGTH;
    if (tag == LINK_FIELD_GEN_PASSWORD) {
      if (l != 0u) return LINK_ERR_VALUE;
      r->gen = true;
    } else {
      uint32_t bit = (tag < 32u) ? 1uL << tag : 0u;
      if (!field_ok(tag, &p[i + 2], l) || r->count >= MAX_FIELDS || ((r->set_tags | r->del_tags) & bit)) {
        return LINK_ERR_VALUE;
      }
      r->f[r->count].tag = tag;
      r->f[r->count].len = l;
      r->f[r->count].data = &p[i + 2];
      r->count++;
      if (l) r->set_tags |= bit; else r->del_tags |= bit;
    }
    i = (uint16_t)(i + 2u + l);
  }
  if (r->gen && ((r->set_tags | r->del_tags) & (1uL << FIELD_PASSWORD))) return LINK_ERR_VALUE;
  if (r->id == 0u) {
    if (r->type == 0u || !(r->set_tags & (1uL << FIELD_TITLE))) return LINK_ERR_VALUE;
    if (r->type == ENTRY_TOTP && !(r->set_tags & (1uL << FIELD_TOTP_SECRET))) return LINK_ERR_VALUE;
  } else if (!vlog_exists(r->id, NULL, NULL)) {
    return LINK_ERR_NOT_FOUND;
  }
  return LINK_OK;
}

static const char *type_word(uint8_t type)
{
  return type == 0u ? "" : entry_type_name(type);
}

/* "user pass url otp" style list of the fields in mask. */
static void field_words(uint32_t mask, bool gen, char *out, size_t max)
{
  static const struct { uint8_t tag; const char *w; } words[] = {
    { FIELD_TITLE, "title" }, { FIELD_USER, "user" }, { FIELD_PASSWORD, "pass" }, { FIELD_URL, "url" },
    { FIELD_NOTES, "note" }, { FIELD_TOTP_SECRET, "otp" }, { FIELD_TOTP_DIGITS, "dig" },
    { FIELD_TOTP_PERIOD, "per" }, { FIELD_TOTP_ALGO, "alg" }, { FIELD_AUTOTYPE, "auto" },
  };
  size_t n = 0;
  out[0] = '\0';
  if (mask & (1uL << FIELD_TOTP_SECRET)) {          /* "otp" covers its parameters */
    mask &= ~((1uL << FIELD_TOTP_DIGITS) | (1uL << FIELD_TOTP_PERIOD) | (1uL << FIELD_TOTP_ALGO));
  }
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
    bool on = (mask & (1uL << words[i].tag)) != 0u || (gen && words[i].tag == FIELD_PASSWORD);
    if (on && n + strlen(words[i].w) + 2u < max) {
      n += (size_t)snprintf(out + n, max - n, "%s%s", n ? " " : "", words[i].w);
    }
  }
}

static void title_of(const put_req_t *r, uint16_t id, char *out, size_t max)
{
  for (uint32_t i = 0; i < r->count; i++) {
    if (r->f[i].tag == FIELD_TITLE) {
      size_t n = r->f[i].len < max - 1u ? r->f[i].len : max - 1u;
      memcpy(out, r->f[i].data, n);
      out[n] = '\0';
      return;
    }
  }
  uint32_t tags;
  uint16_t n = 0;
  if (id == 0u || entry_summary(id, &tags, out, (uint16_t)(max - 1u), &n) != VLOG_OK) n = 0;
  out[n] = '\0';
}

static uint8_t cmd_put(const uint8_t *p, uint16_t len)
{
  put_req_t r;
  uint8_t st = parse_put(p, len, &r);
  if (st != LINK_OK) return st;

  char title[24], old[24], set[22], del[22], l2[22], l3[22], l4[22];
  title_of(&r, 0, title, sizeof(title));
  old[0] = '\0';
  if (r.id) {
    uint32_t tags;
    uint16_t n = 0;
    if (entry_summary(r.id, &tags, old, sizeof(old) - 1u, &n) != VLOG_OK) n = 0;
    old[n] = '\0';
  }
  field_words(r.set_tags & ~(1uL << FIELD_TITLE), r.gen, set, sizeof(set));
  field_words(r.del_tags, false, del, sizeof(del));
  snprintf(l3, sizeof(l3), "set %.17s", set[0] ? set : "-");
  const char *gen = r.gen ? "pass: device-made" : "";
  const char *lines[5];
  if (r.id == 0u) {
    lines[0] = title;
    lines[1] = type_word(r.type);
    lines[2] = l3;
    lines[3] = gen;
    lines[4] = "";
  } else {
    snprintf(l2, sizeof(l2), "-> %.18s", title);
    snprintf(l4, sizeof(l4), "del %.17s", del);
    lines[0] = old;
    lines[1] = title[0] ? l2 : "";
    lines[2] = l3;
    lines[3] = del[0] ? l4 : "";
    lines[4] = gen;
  }
  st = start(OP_PUT, p, len, r.id ? "CHANGE ENTRY?" : "ADD ENTRY?", lines);
  crypto_wipe(&r, sizeof(r));
  return st;
}

static void exec_put(void)
{
  put_req_t r;
  char pw[PWGEN_OUT_MAX];
  size_t pwlen = 0;
  uint8_t st = parse_put(s.req, s.req_len, &r);
  if (st == LINK_OK && r.gen) {
    pwgen_opts_t o;
    ui_gen_get_options(&o);
    if (pwgen_generate(&o, rng, pw, sizeof(pw), &pwlen) && r.count < MAX_FIELDS) {
      r.f[r.count].tag = FIELD_PASSWORD;
      r.f[r.count].len = (uint16_t)pwlen;
      r.f[r.count].data = pw;
      r.count++;
    } else {
      st = LINK_ERR_DEVICE;
    }
  }
  uint16_t id = r.id;
  if (st == LINK_OK) st = vlog_status(entry_update(&id, r.type, r.f, r.count));
  char title[24];
  title_of(&r, id, title, sizeof(title));
  crypto_wipe(pw, sizeof(pw));
  crypto_wipe(&r, sizeof(r));
  finish(st, id);
  ui_link_done(st == LINK_OK ? "entry saved" : "save FAILED", title, true);
}

/* ------------------------------------------------------------------ */
/* DELETE, SESSION, TIME                                               */

static uint8_t cmd_delete(const uint8_t *p, uint16_t len)
{
  if (len != 2u) return LINK_ERR_LENGTH;
  uint16_t id = get16(p);
  uint8_t type = 0;
  if (!vlog_exists(id, &type, NULL)) return LINK_ERR_NOT_FOUND;
  char title[24];
  uint32_t tags;
  uint16_t n = 0;
  if (entry_summary(id, &tags, title, sizeof(title) - 1u, &n) != VLOG_OK) n = 0;
  title[n] = '\0';
  const char *lines[5] = { title, entry_type_name(type), "", "cannot be undone", "" };
  return start(OP_DELETE, p, len, "DELETE ENTRY?", lines);
}

static void exec_delete(void)
{
  uint16_t id = get16(s.req);
  uint8_t st = vlog_status(vlog_delete(id));
  finish(st, id);
  ui_link_done(st == LINK_OK ? "entry deleted" : "delete FAILED", "", true);
}

static uint8_t cmd_session(void)
{
  if (s.session) return LINK_OK;
  static const char *const lines[5] = { "it may list titles,", "user names, URLs.", "never passwords,",
                                        "OTP seeds, notes.", "changes ask again." };
  return start(OP_SESSION, NULL, 0, "ALLOW HOST?", lines);
}

/* SET_TIME (link.c asks first): true = set it now, else *status is the answer. */
bool link_vault_time_check(uint32_t unix_s, uint8_t *status)
{
  uint32_t now;
  uint16_t ms;
  if (s.time_grant_ms != 0u) {
    bool granted = (int32_t)(HAL_GetTick() - s.time_grant_ms) < 0;
    s.time_grant_ms = 0;                                   /* one use */
    if (granted) return true;
  }
  if (vault_state() == VAULT_NONE || !rtc_clock_get_unix(&now, &ms)) return true;   /* first setup */
  int64_t d = (int64_t)unix_s - (int64_t)now;
  if (d >= -TIME_FREE_DELTA_S && d <= TIME_FREE_DELTA_S) return true;

  char l1[32], l2[32], l3[22];
  rtc_datetime_t dt;
  int16_t tz = ui_tz();
  rtc_unix_to_datetime((uint32_t)((int64_t)now + tz * 60), &dt);
  snprintf(l1, sizeof(l1), "now %04u-%02u-%02u %02u:%02u", dt.year, dt.month, dt.day, dt.hour, dt.min);
  rtc_unix_to_datetime((uint32_t)((int64_t)unix_s + tz * 60), &dt);
  snprintf(l2, sizeof(l2), "new %04u-%02u-%02u %02u:%02u", dt.year, dt.month, dt.day, dt.hour, dt.min);
  int64_t a = d < 0 ? -d : d;
  if (a >= 86400) {
    snprintf(l3, sizeof(l3), "%c%lu d %lu h", d < 0 ? '-' : '+', (unsigned long)(a / 86400),
             (unsigned long)(a % 86400 / 3600));
  } else {
    snprintf(l3, sizeof(l3), "%c%lu h %lu min", d < 0 ? '-' : '+', (unsigned long)(a / 3600),
             (unsigned long)(a % 3600 / 60));
  }
  const char *lines[5] = { l1, l2, l3, "", "2FA codes follow it" };
  *status = start(OP_TIME, NULL, 0, "SET CLOCK?", lines);
  return false;
}

/* ------------------------------------------------------------------ */
/* BACKUP, RESTORE                                                     */

static uint8_t backup_status(backup_result_t r)
{
  switch (r) {
    case BACKUP_OK:         return LINK_OK;
    case BACKUP_ERR_NO_KEY: return LINK_ERR_NO_KEY;
    case BACKUP_ERR_LOCKED: return LINK_ERR_LOCKED;
    case BACKUP_ERR_FORMAT: return LINK_ERR_VALUE;
    case BACKUP_ERR_AUTH:   return LINK_ERR_AUTH;
    case BACKUP_ERR_STATE:  return LINK_ERR_NO_REQUEST;
    default:                return LINK_ERR_DEVICE;
  }
}

static uint8_t cmd_backup(uint16_t len)
{
  if (len) return LINK_ERR_LENGTH;
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;
  if (!backup_key_exists()) return LINK_ERR_NO_KEY;
  char l1[22];
  snprintf(l1, sizeof(l1), "all %u entries,", backup_entry_count());
  const char *lines[5] = { l1, "locked with your", "backup words.", "the computer gets", "only ciphertext." };
  return start(OP_BACKUP, NULL, 0, "EXPORT BACKUP?", lines);
}

static void exec_backup(void)
{
  uint8_t hdr[BACKUP_HDR_LEN];
  bool valid;
  uint32_t now = 0;
  uint16_t ms;
  valid = rtc_clock_get_unix(&now, &ms);
  backup_result_t r = backup_export_begin(valid ? now : 0u, hdr);
  finish_data(backup_status(r), hdr, sizeof(hdr));
  s.export_noticed = false;
  ui_link_done(r == BACKUP_OK ? "backup allowed" : "backup FAILED", r == BACKUP_OK ? "sending..." : backup_result_name(r),
               false);
}

/* Request: index u32. Response: the record ([flags][len][ciphertext][tag]). */
static uint8_t cmd_backup_read(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len != 4u) return LINK_ERR_LENGTH;
  uint32_t index = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
  bool last = false;
  backup_result_t r = backup_export_next(index, out, olen, &last);
  if (r == BACKUP_OK && last && !s.export_noticed) {
    s.export_noticed = true;
    ui_link_notice("backup sent", "encrypted");
  }
  return backup_status(r);
}

static uint8_t cmd_restore(const uint8_t *p, uint16_t len)
{
  backup_info_t inf;
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;          /* do not disturb a running request */
  uint8_t st = backup_status(backup_restore_begin(p, len, &inf));
  if (st != LINK_OK) return st;
  bool stored = backup_restore_use_stored_key();
  char l1[32], l2[32], l3[32];
  if (inf.created != 0u) {
    rtc_datetime_t dt;
    rtc_unix_to_datetime((uint32_t)((int64_t)inf.created + ui_tz() * 60), &dt);
    snprintf(l1, sizeof(l1), "made %04u-%02u-%02u", dt.year, dt.month, dt.day);
  } else {
    snprintf(l1, sizeof(l1), "date unknown");
  }
  snprintf(l2, sizeof(l2), "%u entries in it", inf.entries);
  snprintf(l3, sizeof(l3), "replaces all %u here", backup_entry_count());
  const char *lines[5] = { l1, l2, l3, "", stored ? "" : "then: enter words" };
  st = start(OP_RESTORE, NULL, 0, "RESTORE ALL?", lines);
  if (st != LINK_PENDING) {
    backup_abort();
  } else {
    s.phase = RS_CONFIRM;
  }
  return st;
}

/* Request: pass u8, index u32, record. Response: done u8, entries u16. */
static uint8_t cmd_restore_write(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len < 5u) return LINK_ERR_LENGTH;
  uint32_t index = (uint32_t)p[1] | ((uint32_t)p[2] << 8) | ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 24);
  bool done = false;
  uint16_t count = 0;
  backup_result_t r = backup_restore_record(p[0], index, &p[5], (uint16_t)(len - 5u), &done, &count);
  if (p[0] == 1u && (index == 0u || done)) ui_refresh_entries();
  if (r == BACKUP_OK && p[0] == 1u && done) {
    char m[22];
    snprintf(m, sizeof(m), "%u entries", count);
    ui_link_notice("backup restored", m);
  }
  out[0] = done ? 1u : 0u;
  put16(&out[1], count);
  *olen = 3;
  return backup_status(r);
}

/* Restore after the owner allowed it: words, key derivation. */
static void restore_poll(void)
{
  uint16_t idx[BACKUP_WORDS];
  if (!unlocked()) {
    finish(LINK_ERR_DENIED, 0);
    backup_abort();
    return;
  }
  if (s.phase == RS_WORDS) {
    int w = ui_link_words_result(idx);
    if (w == 0 && (HAL_GetTick() - s.t0) > WORDS_TIMEOUT_MS) w = -1;
    if (w < 0) {
      finish(LINK_ERR_DENIED, 0);
      backup_abort();
      ui_link_done("restore", "cancelled", false);
    } else if (w > 0) {
      bool ok = backup_restore_kdf_start(idx);
      crypto_wipe(idx, sizeof(idx));
      if (!ok) {
        finish(LINK_ERR_DEVICE, 0);
        backup_abort();
        ui_link_done("restore FAILED", "", false);
        return;
      }
      s.phase = RS_KDF;
      s.kdf_shown = 0;
      ui_link_progress("checking words", 0);
    }
    return;
  }
  /* RS_KDF */
  int k = backup_kdf_step(KDF_SLICE_MS);
  if (k == 0) {
    uint8_t pc = backup_kdf_percent();
    if (pc >= s.kdf_shown + 25u) {
      s.kdf_shown = pc;
      ui_link_progress("checking words", pc);
    }
  } else if (k < 0) {
    finish(LINK_ERR_DEVICE, 0);
    backup_abort();
    ui_link_done("restore FAILED", "", false);
  } else if (backup_restore_check_key()) {
    finish(LINK_OK, 0);
    ui_link_done("words accepted", "receiving backup", false);
  } else {
    s.phase = RS_WORDS;
    s.t0 = HAL_GetTick();
    ui_link_words(true);
  }
}

/* ------------------------------------------------------------------ */
/* LIST, GET                                                           */

/* Request: after u16. Response: [id u16][type u8][flags u8][tlen u8][title]...
 * as many as fit; empty = end. */
static uint8_t cmd_list(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len != 2u) return LINK_ERR_LENGTH;
  uint16_t n = 0;
  for (uint16_t id = vlog_next(get16(p)); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0;
    uint32_t tags = 0;
    char title[LIST_TITLE_MAX];
    uint16_t tl = 0;
    (void)vlog_exists(id, &type, NULL);
    vlog_result_t r = entry_summary(id, &tags, title, sizeof(title), &tl);
    if (n + 5u + tl > LINK_MAX_PAYLOAD) break;
    put16(&out[n], id);
    out[n + 2] = type;
    out[n + 3] = (uint8_t)(field_flags(tags) | (r != VLOG_OK ? LINK_EF_ERROR : 0u));
    out[n + 4] = (uint8_t)tl;
    memcpy(&out[n + 5], title, tl);
    n = (uint16_t)(n + 5u + tl);
  }
  *olen = n;
  return LINK_OK;
}

/* Request: id u16. Response: id u16, type u8, flags u8, then the public
 * fields [tag u8][len u8][value]: title, user, url, TOTP digits/period/algo.
 * Fields that do not fit are left out (flag LINK_EF_TRUNCATED). */
static uint8_t cmd_get(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  static const uint8_t pub[] = { FIELD_TITLE, FIELD_USER, FIELD_URL, FIELD_TOTP_DIGITS, FIELD_TOTP_PERIOD,
                                 FIELD_TOTP_ALGO };
  if (len != 2u) return LINK_ERR_LENGTH;
  uint16_t id = get16(p);
  uint8_t type = 0;
  uint32_t tags = 0;
  if (!vlog_exists(id, &type, NULL)) return LINK_ERR_NOT_FOUND;
  uint8_t st = vlog_status(entry_summary(id, &tags, NULL, 0, NULL));
  if (st != LINK_OK) return st;
  uint8_t flags = field_flags(tags);
  uint16_t n = 4;
  for (size_t i = 0; i < sizeof(pub); i++) {
    if (!(tags & (1uL << pub[i]))) continue;
    uint16_t l = 0;
    uint8_t *v = &out[n + 2];
    uint16_t room = (uint16_t)(LINK_MAX_PAYLOAD - n - 2u);
    if (n + 2u > LINK_MAX_PAYLOAD || entry_field(id, (entry_field_t)pub[i], v, room > 255u ? 255u : room, &l) != VLOG_OK) {
      flags |= LINK_EF_TRUNCATED;
      continue;
    }
    out[n] = pub[i];
    out[n + 1] = (uint8_t)l;
    n = (uint16_t)(n + 2u + l);
  }
  put16(out, id);
  out[2] = type;
  out[3] = flags;
  *olen = n;
  return LINK_OK;
}

/* ------------------------------------------------------------------ */

uint8_t link_vault_cmd(uint8_t cmd, const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  *olen = 0;
  switch (cmd) {
    case LINK_CMD_LOCK:
      if (len) return LINK_ERR_LENGTH;
      if (unlocked()) ui_lock();
      return LINK_OK;
    case LINK_CMD_POLL:
      if (len) return LINK_ERR_LENGTH;
      if (s.state == ST_WAITING) return LINK_PENDING;
      if (s.state == ST_IDLE) return LINK_ERR_NO_REQUEST;
      /* the outcome stays until the next request: a lost answer can be polled again */
      memcpy(out, s.result, s.result_len);
      *olen = s.result_len;
      return s.status;
    case LINK_CMD_CANCEL:
      if (s.state == ST_WAITING) {
        finish(LINK_ERR_DENIED, 0);
        s.state = ST_IDLE;
        ui_link_done(NULL, NULL, false);
      }
      backup_abort();
      return LINK_OK;
    default:
      break;
  }

  /* vault commands */
  if (!unlocked()) return LINK_ERR_LOCKED;
  if (cmd == LINK_CMD_SESSION) return len ? LINK_ERR_LENGTH : cmd_session();
  if (!s.session) return LINK_ERR_NO_SESSION;
  switch (cmd) {
    case LINK_CMD_LIST:   return cmd_list(p, len, out, olen);
    case LINK_CMD_GET:    return cmd_get(p, len, out, olen);
    case LINK_CMD_PUT:    return cmd_put(p, len);
    case LINK_CMD_DELETE: return cmd_delete(p, len);
    case LINK_CMD_BACKUP: return cmd_backup(len);
    case LINK_CMD_BACKUP_READ: return cmd_backup_read(p, len, out, olen);
    case LINK_CMD_RESTORE: return cmd_restore(p, len);
    case LINK_CMD_RESTORE_WRITE: return cmd_restore_write(p, len, out, olen);
    default:              return LINK_ERR_UNKNOWN;
  }
}

void link_vault_poll(void)
{
  static bool was_unlocked;
  if (!unlocked()) {
    s.session = false;
    if (was_unlocked) backup_abort();                      /* the vault locked: forget transfers */
    was_unlocked = false;
  } else {
    was_unlocked = true;
  }
  if (s.state != ST_WAITING) return;
  if (s.op == OP_RESTORE && s.phase != RS_CONFIRM) {
    restore_poll();
    return;
  }

  int a = ui_link_answer();
  if (a == 0 && (HAL_GetTick() - s.t0) > CONFIRM_TIMEOUT_MS) {
    finish(LINK_ERR_DENIED, 0);
    backup_abort();
    ui_link_done("timed out", "nothing changed", false);
    return;
  }
  if (a == 0) return;
  if (a < 0 || (s.op != OP_TIME && !unlocked())) {
    finish(LINK_ERR_DENIED, 0);
    if (s.op == OP_RESTORE) backup_abort();
    ui_link_done(NULL, NULL, false);
    return;
  }
  switch (s.op) {
    case OP_SESSION:
      s.session = true;
      finish(LINK_OK, 0);
      ui_link_done("host allowed", "until the vault locks", false);
      break;
    case OP_PUT:
      exec_put();
      break;
    case OP_DELETE:
      exec_delete();
      break;
    case OP_BACKUP:
      exec_backup();
      break;
    case OP_RESTORE:
      if (backup_restore_has_key()) {
        finish(LINK_OK, 0);
        ui_link_done("restore allowed", "receiving backup", false);
      } else {
        s.phase = RS_WORDS;
        s.t0 = HAL_GetTick();
        ui_link_words(false);
      }
      break;
    case OP_TIME:
      s.time_grant_ms = HAL_GetTick() + TIME_GRANT_MS;
      if (s.time_grant_ms == 0u) s.time_grant_ms = 1u;
      finish(LINK_OK, 0);
      ui_link_done("clock change", "allowed", false);
      break;
    default:
      finish(LINK_ERR_DEVICE, 0);
      ui_link_done(NULL, NULL, false);
      break;
  }
}

bool link_vault_session(void)
{
  return s.session;
}
