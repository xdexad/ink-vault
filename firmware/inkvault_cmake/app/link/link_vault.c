/* Companion link, protocol v2: vault commands and on-device confirmation.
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
#include "kconfirm.h"

#include <stdio.h>
#include <string.h>

#include "backup.h"
#include "crypto.h"
#include "bootupd.h"
#include "fill_policy.h"
#include "entries.h"
#include "main.h"
#include "otp.h"
#include "put_scan.h"
#include "pwgen.h"
#include "sandbox.h"
#include "secret_ram.h"
#include "rtc_clock.h"
#include "settings.h"
#include "ui.h"
#include "usb.h"
#include "vault.h"
#include "vlog.h"
#ifndef INKVAULT_AUDIT
#define INKVAULT_AUDIT 0
#endif
#if INKVAULT_AUDIT
#include "audit.h"
#endif

#define CONFIRM_TIMEOUT_MS  60000u
#define WORDS_TIMEOUT_MS    600000u  /* restore: entering the six words */
#define KDF_SLICE_MS        25u      /* key derivation work per main-loop pass */
#define TIME_GRANT_MS       15000u   /* SET_TIME accepted after a confirmed request */
#define IMPORT_MAX          250u     /* entries one import confirmation may add */
#define IMPORT_IDLE_MS      60000u   /* an import grant ends after this long without a PUT */
#define TIME_FREE_DELTA_S   300      /* smaller clock corrections need no confirmation */
#define TIME_GRANT_SLACK_S  2        /* the granted SET_TIME must be the shown time (+ elapsed) */
#define MAX_FIELDS          PUT_MAX_FIELDS
#define LIST_TITLE_MAX      48u

typedef enum { OP_NONE = 0, OP_SESSION, OP_PUT, OP_DELETE, OP_TIME, OP_BACKUP, OP_RESTORE, OP_DFU, OP_PAIR, OP_SETTING,
               OP_IMPORT, OP_BOOT } op_t;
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
  bool merge;                         /* OP_RESTORE: merge, not replace */
  uint8_t kdf_shown;                  /* progress shown on the screen */
  bool export_noticed;                /* "backup saved" shown */
  uint8_t req[LINK_MAX_PAYLOAD];      /* the pending request (may hold secrets) */
  uint16_t req_len;
  uint32_t t0;
  uint32_t time_grant_ms;             /* != 0: SET_TIME allowed until then */
  uint32_t time_req_unix;             /* the time the owner saw on "SET CLOCK?" ... */
  uint32_t time_req_tick;             /* ... and when it was asked (it advances with the tick) */
  uint32_t time_free_used;            /* sum of |unconfirmed clock changes| since boot or the last confirmed change */
  bool dfu_go;                        /* the owner allowed ENTER_DFU */
  bool pair_go;                       /* the owner confirmed the SAS */
  uint16_t out_max;                   /* LIST / GET response limit (0 = LINK_MAX_PAYLOAD) */
  uint16_t fresh;                     /* the entry this session added last: APPEND may grow its notes */
  struct {                            /* import grant: new entries without a confirmation each */
    bool on;
    uint16_t total, left, added;
    uint32_t last_ms;                 /* the grant or the last PUT under it */
  } imp;
} s SECRET_RAM_APP;

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }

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
  if (status != LINK_OK) kconfirm_cancel();          /* refused or failed: no hold for it stays armed */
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

/* SETTINGS_SET fields (below) */
enum { SET_MODE = 1, SET_AUTOLOCK, SET_SLEEP, SET_TZ, SET_FULL, SET_LEDS, SET_IDLE, SET_USB_LOCK, SET_HOST_INFO,
       SET_LIST_ORDER, SET_THEME };

/* The protective settings after a SETTINGS_SET request (kconfirm.h, KC_OP_SETTINGS). */
static uint32_t setting_arg(const uint8_t *p, uint16_t len)
{
  uint32_t al = ui_autolock();
  bool usb = ui_usb_lock();
  if (len == 3u && p[0] == SET_AUTOLOCK) al = (uint32_t)p[1] | (uint32_t)p[2] << 8;
  if (len == 2u && p[0] == SET_USB_LOCK) usb = p[1] != 0u;
  return kconfirm_settings_arg(al, usb) | (ui_host_text() ? 1u << 17 : 0u);   /* computer text stays as it is */
}

static uint8_t start(op_t op, const uint8_t *p, uint16_t len, const char *head, const char *const lines[5])
{
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;
  if (!ui_link_ask(head, lines)) return LINK_ERR_BUSY;
  /* The kernel watches B4 itself and lets only this operation through after the hold (kconfirm.h). */
  uint32_t arg = len >= 2u ? (uint32_t)get16(p) : 0u;
  switch (op) {
    case OP_PUT:     kconfirm_arm(KC_OP_CHANGE, arg); break;
    case OP_DELETE:  kconfirm_arm(KC_OP_DELETE, arg); break;
    case OP_TIME:    kconfirm_arm(KC_OP_TIME, (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
                                              (uint32_t)p[3] << 24); break;
    case OP_RESTORE: kconfirm_arm(KC_OP_RESTORE, s.merge ? 1u : 0u); break;
    case OP_DFU:     kconfirm_arm(KC_OP_DFU, 0u); break;
    case OP_SETTING: kconfirm_arm(KC_OP_SETTINGS, setting_arg(p, len)); break;
    case OP_BOOT:    kconfirm_arm(KC_OP_BOOTUPD, bootupd_arg()); break;
    default:         break;
  }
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
  uint32_t set_tags, del_tags;        /* tags 0..31 */
  uint16_t id_set, id_del;            /* identity tags 32..47 */
} put_req_t;

/* Request: id u16, type u8, then fields [tag u8][len u8][value]. The field list is walked and
 * each value checked by put_scan() in the unprivileged sandbox, on a copy (put_scan.h); here the
 * result is checked against the request again (offsets, tags, lengths, no duplicates) and the
 * rules that need the vault are applied. r->f[].data point into p. */
static uint8_t parse_put(const uint8_t *p, uint16_t len, put_req_t *r)
{
  memset(r, 0, sizeof(*r));
  if (len < 3u || len > LINK_MAX_PAYLOAD) return LINK_ERR_LENGTH;
  put_scan_t *sc = (put_scan_t *)sandbox_data();
  memset(sc, 0, sizeof(*sc));
  sc->len = len;
  memcpy(sc->in, p, len);
  uint32_t st = sandbox_call(put_scan, sc);
  uint8_t count = sc->count, tag[PUT_MAX_FIELDS], flen[PUT_MAX_FIELDS];
  uint16_t off[PUT_MAX_FIELDS];
  bool gen = sc->gen != 0u;
  memcpy(tag, sc->tag, sizeof(tag));
  memcpy(flen, sc->flen, sizeof(flen));
  memcpy(off, sc->off, sizeof(off));
  crypto_wipe(sc, sizeof(*sc));                    /* the copy may hold a password */
  if (st != LINK_OK) return st == LINK_ERR_LENGTH ? LINK_ERR_LENGTH : LINK_ERR_VALUE;
  if (count > MAX_FIELDS) return LINK_ERR_VALUE;   /* never trust the result */
  r->id = get16(p);
  r->type = p[2];
  if (r->type == ENTRY_KEY || r->type > ENTRY_CARD) return LINK_ERR_VALUE;
  r->gen = gen;
  /* The fields and at most one generate marker (80 00) must cover the request exactly, and every
   * value passes the same checks again: a parser gone wrong can neither hide nor add a field. */
  bool marker = false;
  uint16_t end = 3;                                /* fields are in order and do not overlap */
  for (uint8_t k = 0; k <= count; k++) {
    uint32_t next = k < count ? (uint32_t)off[k] - 2u : len;
    if ((k < count && off[k] < 2u) || next > len) return LINK_ERR_VALUE;
    if (next == (uint32_t)end + 2u && !marker && gen && p[end] == LINK_FIELD_GEN_PASSWORD && p[end + 1u] == 0u) {
      marker = true;
      end = (uint16_t)(end + 2u);
    }
    if (next != end) return LINK_ERR_VALUE;
    if (k == count) break;
    uint8_t t = tag[k], l = flen[k];
    if ((uint32_t)off[k] + l > len || p[off[k] - 2u] != t || p[off[k] - 1u] != l ||
        t == LINK_FIELD_GEN_PASSWORD || !put_field_ok(t, &p[off[k]], l)) {
      return LINK_ERR_VALUE;
    }
    uint32_t bit = (t < 32u) ? 1uL << t : 0u;
    uint16_t ibit = (t >= 32u && t < 48u) ? (uint16_t)(1u << (t - 32u)) : 0u;
    if ((bit == 0u && ibit == 0u) || ((r->set_tags | r->del_tags) & bit) || ((r->id_set | r->id_del) & ibit)) {
      return LINK_ERR_VALUE;
    }
    r->f[k].tag = t;
    r->f[k].len = l;
    r->f[k].data = &p[off[k]];
    if (l) { r->set_tags |= bit; r->id_set |= ibit; } else { r->del_tags |= bit; r->id_del |= ibit; }
    end = (uint16_t)(off[k] + l);
  }
  if (gen != marker) return LINK_ERR_VALUE;
  r->count = count;
  if (r->gen && ((r->set_tags | r->del_tags) & (1uL << FIELD_PASSWORD))) return LINK_ERR_VALUE;
  uint8_t old_type = 0;
  if (r->id != 0u && !vlog_exists(r->id, &old_type, NULL)) return LINK_ERR_NOT_FOUND;
  uint8_t eff = r->type ? r->type : old_type;
  /* identity fields only in identity profiles, card fields only in cards; both carry no passwords /
   * OTP seeds; an entry never changes to or from a card (its number would stay behind) */
  const uint16_t card_bits = (uint16_t)((1u << (FIELD_CARD_HOLDER - 32u)) | (1u << (FIELD_CARD_NUMBER - 32u)) |
                                        (1u << (FIELD_CARD_EXPIRY - 32u)));
  uint16_t ext = (uint16_t)(r->id_set | r->id_del);
  if ((ext & ~card_bits) && eff != ENTRY_IDENTITY) return LINK_ERR_VALUE;
  if ((ext & card_bits) && eff != ENTRY_CARD) return LINK_ERR_VALUE;
  if (r->id != 0u && r->type != 0u && r->type != old_type && (r->type == ENTRY_CARD || old_type == ENTRY_CARD)) {
    return LINK_ERR_VALUE;
  }
  if ((eff == ENTRY_IDENTITY || eff == ENTRY_CARD) &&
      (r->gen || ((r->set_tags | r->del_tags) & ~((1uL << FIELD_TITLE) | (1uL << FIELD_NOTES) | (1uL << FIELD_PINNED))))) {
    return LINK_ERR_VALUE;
  }
  if (eff == ENTRY_CARD && (r->id_del & (1u << (FIELD_CARD_NUMBER - 32u)))) return LINK_ERR_VALUE;
  if (r->id == 0u) {
    if (r->type == 0u || !(r->set_tags & (1uL << FIELD_TITLE))) return LINK_ERR_VALUE;
    if (r->type == ENTRY_TOTP && !(r->set_tags & (1uL << FIELD_TOTP_SECRET))) return LINK_ERR_VALUE;
    if (r->type == ENTRY_IDENTITY && !(r->id_set & (1u << (FIELD_ID_PROFILE - 32u)))) return LINK_ERR_VALUE;
    if (r->type == ENTRY_CARD && (!(r->id_set & (1u << (FIELD_CARD_NUMBER - 32u))) ||
                                  !(r->id_set & (1u << (FIELD_CARD_EXPIRY - 32u))))) return LINK_ERR_VALUE;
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
    { FIELD_EXPIRES, "exp" }, { FIELD_PINNED, "pin" }, { FIELD_CHANGED, "chg" },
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

static uint8_t put_imported(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen);

static uint8_t cmd_put(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  put_req_t r;
  uint8_t st = parse_put(p, len, &r);
  if (st != LINK_OK) return st;
  if (r.id == 0u && s.imp.on && s.imp.left > 0u) {
    crypto_wipe(&r, sizeof(r));
    return put_imported(p, len, out, olen);
  }
  if (r.id) {                       /* a smart-card key or a passkey record is never changed over the link */
    uint8_t cur_type = 0;
    if (vlog_exists(r.id, &cur_type, NULL) && (cur_type == ENTRY_KEY || cur_type == ENTRY_PASSKEY)) return LINK_ERR_DENIED;
  }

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
  if (r.id_set) {
    unsigned c = 0;
    for (uint16_t b = r.id_set; b; b &= (uint16_t)(b - 1u)) c++;
    bool card = (r.id_set & (uint16_t)(7u << (FIELD_CARD_HOLDER - 32u))) != 0u;   /* card: never the number */
    snprintf(set + strlen(set), sizeof(set) - strlen(set), "%s%u %s", set[0] ? " " : "", c, card ? "card" : "profile");
  }
  char cardl[22];
  cardl[0] = '\0';
  for (uint32_t k = 0; k < r.count; k++) {          /* "card •••• 1234" for a new / replaced number */
    if (r.f[k].tag == FIELD_CARD_NUMBER && r.f[k].len >= 4u) {
      snprintf(cardl, sizeof(cardl), "card \x01\x01\x01\x01 %.4s", (const char *)r.f[k].data + r.f[k].len - 4u);
    }
  }
  field_words(r.del_tags, false, del, sizeof(del));
  snprintf(l3, sizeof(l3), "set %.17s", set[0] ? set : "-");
  const char *gen = r.gen ? "pass: device-made" : "";
  const char *lines[5];
  if (r.id == 0u) {
    lines[0] = title;
    lines[1] = type_word(r.type);
    lines[2] = l3;
    lines[3] = cardl[0] ? cardl : gen;
    lines[4] = "";
  } else {
    snprintf(l2, sizeof(l2), "-> %.18s", title);
    snprintf(l4, sizeof(l4), "del %.17s", del);
    lines[0] = old;
    lines[1] = title[0] ? l2 : "";
    lines[2] = l3;
    lines[3] = del[0] ? l4 : "";
    lines[4] = cardl[0] ? cardl : gen;
  }
  st = start(OP_PUT, p, len, r.id ? "CHANGE ENTRY?" : "ADD ENTRY?", lines);
  crypto_wipe(&r, sizeof(r));
  return st;
}

/* Store a PUT request (parsed again: the copy in s.req or the frame itself); *id is the new or
 * changed id, title the entry's title for the screen. */
static uint8_t put_now(const uint8_t *p, uint16_t len, uint16_t *id, char *title, size_t tmax)
{
  put_req_t r;
  char pw[PWGEN_OUT_MAX];
  size_t pwlen = 0;
  uint8_t st = parse_put(p, len, &r);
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
  *id = r.id;
  if (st == LINK_OK) st = vlog_status(entry_update(id, r.type, r.f, r.count));
  title_of(&r, *id, title, tmax);
  crypto_wipe(pw, sizeof(pw));
  crypto_wipe(&r, sizeof(r));
  return st;
}

static void exec_put(void)
{
  char title[24];
  uint16_t id = 0;
  bool added = s.req_len >= 2u && get16(s.req) == 0u;
  uint8_t st = put_now(s.req, s.req_len, &id, title, sizeof(title));
  s.fresh = (st == LINK_OK && added) ? id : 0u;
  finish(st, id);
  ui_link_done(st == LINK_OK ? "entry saved" : "save FAILED", title, true);
}

/* ------------------------------------------------------------------ */
/* IMPORT: one confirmation for up to IMPORT_MAX new entries           */

/* The grant ends: used up, idle, locked, port closed, cancelled or replaced. One audit record. */
static void import_end(const char *why)
{
  if (!s.imp.on) return;
  s.imp.on = false;
#if INKVAULT_AUDIT
  char t[24];
  snprintf(t, sizeof(t), "%u of %u added", (unsigned)s.imp.added, (unsigned)s.imp.total);
  audit_add(AUDIT_IMPORT, 0, 0, "", t, NULL, 0, s.imp.added, 0, why);
#endif
  char m2[24];
  snprintf(m2, sizeof(m2), "%u entries added", (unsigned)s.imp.added);
  ui_link_notice("import ended", m2);
}

/* Request: count u16 (1..IMPORT_MAX). Only additions: a PUT with id 0 under the grant is stored
 * at once; changes, deletes and everything else are still confirmed one by one. */
static uint8_t cmd_import(const uint8_t *p, uint16_t len)
{
  if (len != 2u) return LINK_ERR_LENGTH;
  uint16_t n = get16(p);
  if (n == 0u || n > IMPORT_MAX) return LINK_ERR_VALUE;
  import_end("replaced");
  char l0[22];
  snprintf(l0, sizeof(l0), "%u new entries", (unsigned)n);
  const char *lines[5] = { l0, "from this computer.", "only additions:", "nothing changed or", "deleted." };
  return start(OP_IMPORT, p, len, "IMPORT?", lines);
}

/* PUT of a new entry while an import grant is open: stored without a screen of its own. */
static uint8_t put_imported(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;     /* another question is on the screen */
  char title[24];
  uint16_t id = 0;
  uint8_t st = put_now(p, len, &id, title, sizeof(title));
  crypto_wipe(title, sizeof(title));
  if (st != LINK_OK) return st;
  s.fresh = id;
  s.imp.left--;
  s.imp.added++;
  s.imp.last_ms = HAL_GetTick();
  put16(out, id);
  *olen = 2;
  if (s.imp.left == 0u) {
    import_end("done");
  } else if (s.imp.added == 1u || (s.imp.added % 10u) == 0u) {
    char m2[24];
    snprintf(m2, sizeof(m2), "%u of %u", (unsigned)s.imp.added, (unsigned)s.imp.total);
    ui_link_notice("importing", m2);
  }
  return LINK_OK;
}

/* ------------------------------------------------------------------ */
/* DELETE, SESSION, TIME                                               */

/* APPEND (v6): id u16, tag u8 (notes), bytes: the notes of the entry this session added last grow by
 * these bytes, without another confirmation (it is the same as having added the entry whole). The kernel
 * checks it again (entry_append). */
static uint8_t cmd_append(const uint8_t *p, uint16_t len)
{
  if (len < 4u) return LINK_ERR_LENGTH;
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;
  uint16_t id = get16(p);
  if (id == 0u || id != s.fresh) return LINK_ERR_DENIED;
  if (p[2] != FIELD_NOTES) return LINK_ERR_VALUE;
  uint8_t st = vlog_status(entry_append(id, p[2], &p[3], (uint16_t)(len - 3u)));
  if (st != LINK_OK) s.fresh = 0u;
  if (s.imp.on) s.imp.last_ms = HAL_GetTick();      /* an import with long notes is still busy */
  return st;
}

/* BOOT_UPDATE (v8): sub-command u8, then
 *   0 begin                      erase the staging area
 *   1 write  off u32, bytes      program the .ivbl file (16-byte multiples, in order)
 *   2 check                      -> status u8, version u32, installed u32, size u32, key u8, dev u8, sha8
 *   3 install                    "NEW BOOTLOADER?" on the device; POLL -> status u8
 * Answers of 0..2 carry the bootupd_status_t (0 = ok) as their first byte. */
static uint8_t cmd_boot_update(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len < 1u) return LINK_ERR_LENGTH;
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;
  bootupd_status_t r;
  bootupd_info_t info;
  memset(&info, 0, sizeof(info));
  switch (p[0]) {
    case 0:
      if (len != 1u) return LINK_ERR_LENGTH;
      r = bootupd_begin();
      break;
    case 1:
      if (len < 6u) return LINK_ERR_LENGTH;
      r = bootupd_write((uint32_t)p[1] | (uint32_t)p[2] << 8 | (uint32_t)p[3] << 16 | (uint32_t)p[4] << 24, p + 5,
                        (uint32_t)(len - 5u));
      break;
    case 2:
      if (len != 1u) return LINK_ERR_LENGTH;
      r = bootupd_check(&info);
      out[0] = (uint8_t)r;
      put32(out + 1, info.version);
      put32(out + 5, info.current);
      put32(out + 9, info.size);
      out[13] = info.key_index;
      out[14] = info.dev_boot ? 1u : 0u;
      memcpy(out + 15, info.sha8, 8u);
      *olen = 23u;
      return LINK_OK;
    case 3: {
      if (len != 1u) return LINK_ERR_LENGTH;
      r = bootupd_check(&info);
      if (r != BU_OK) break;
      static char l1[24], l2[24];
      snprintf(l1, sizeof(l1), "bootloader v%lu -> v%lu", (unsigned long)info.current, (unsigned long)info.version);
      snprintf(l2, sizeof(l2), "%s key, %02x%02x%02x%02x", info.key_index == 0u ? "release" : "dev", info.sha8[0],
               info.sha8[1], info.sha8[2], info.sha8[3]);
      const char *const lines[5] = { l1, l2, "keep the power on", "(about 0.2 s).", "not you? DENY." };
      return start(OP_BOOT, NULL, 0, "NEW BOOTLOADER?", lines);
    }
    default:
      return LINK_ERR_VALUE;
  }
  out[0] = (uint8_t)r;
  *olen = 1u;
  return LINK_OK;
}

static void exec_boot(void)
{
  bootupd_status_t r = bootupd_install();
  uint8_t code = (uint8_t)r;
  finish_data(LINK_OK, &code, 1u);
  ui_link_done(r == BU_OK ? "bootloader" : "not installed", r == BU_OK ? "installed" : bootupd_status_name(r), false);
}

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
  /* exactly what a session's LIST / GET can return */
  static const char *const lines[5] = { "it may read titles,", "users, URLs, names,", "addresses, card end.",
                                        "never passwords,", "OTP seeds, notes." };
  return start(OP_SESSION, NULL, 0, "ALLOW HOST?", lines);
}

/* ------------------------------------------------------------------ */
/* HOST_STATUS                                                         */

#define HOST_STATUS_MIN_MS 5000u        /* rate limit */
#define HOST_CODE_MAX      5u           /* 1 fill done, 2 fill blocked, 3 clock synced, 4 expires, 5 backup */

/* Weak fallback for builds without the UI (fuzz harness); ui.c has the real one. */
__attribute__((weak)) void ui_host_status(uint8_t cpu, uint8_t ram, uint8_t code) { (void)cpu; (void)ram; (void)code; }

static bool vault_present(void) { return vault_state() != VAULT_NONE; }

uint8_t link_vault_host_status(const uint8_t *p, uint16_t len)
{
  static uint32_t last_ms;
  static bool seen;
  if (len < 4u || len != 4u + 3u * (uint16_t)p[3]) return LINK_ERR_LENGTH;
  if (p[0] != 1u || p[3] > 4u) return LINK_ERR_VALUE;
  if ((p[1] > 100u && p[1] != 255u) || (p[2] > 100u && p[2] != 255u)) return LINK_ERR_VALUE;
  uint8_t code = 0;
  for (uint8_t i = 0; i < p[3]; i++) {
    uint8_t c = p[4u + 3u * i];
    if (c < 1u || c > HOST_CODE_MAX) return LINK_ERR_VALUE;
    code = c;                                         /* the newest one is shown */
  }
  if (!vault_present()) return LINK_ERR_LOCKED;              /* a vault must exist */
  if (!ui_host_info()) return LINK_ERR_DENIED;
  uint32_t now = HAL_GetTick();
  if (seen && (now - last_ms) < HOST_STATUS_MIN_MS) return LINK_ERR_BUSY;
  seen = true;
  last_ms = now;
  ui_host_status(p[1], p[2], unlocked() ? code : 0u);         /* locked: numbers only, codes dropped */
  return LINK_OK;
}

/* ------------------------------------------------------------------ */
/* HOST_PAGE (v9)                                                      */

#define HOST_PAGE_MIN_MS 2000u          /* rate limit */

/* Weak fallback for builds without the UI (fuzz harness); ui_hostpage.c has the real one. */
__attribute__((weak)) void ui_host_page(const host_page_t *p) { (void)p; }

uint8_t link_vault_host_page(const uint8_t *p, uint16_t len, bool secure)
{
  static uint32_t last_ms;
  static bool seen;
  static host_page_t pg;
  if (!secure) return LINK_ERR_NOT_PAIRED;                   /* a paired computer only */
  host_page_result_t r = host_page_parse(p, len, &pg);
  if (r != HOST_PAGE_OK) return r == HOST_PAGE_ERR_LENGTH ? LINK_ERR_LENGTH : LINK_ERR_VALUE;
  if (!unlocked()) return LINK_ERR_LOCKED;
  if (!ui_host_info() || !ui_host_text()) return LINK_ERR_DENIED;
  uint32_t now = HAL_GetTick();
  if (seen && (now - last_ms) < HOST_PAGE_MIN_MS) return LINK_ERR_BUSY;
  seen = true;
  last_ms = now;
  ui_host_page(&pg);
  return LINK_OK;
}

/* SET_TIME (link.c asks first): true = set it now, else *status is the answer. */
bool link_vault_time_check(uint32_t unix_s, uint8_t *status)
{
  uint32_t now;
  uint16_t ms;
  if (s.time_grant_ms != 0u) {
    uint32_t tick = HAL_GetTick();
    bool granted = (int32_t)(tick - s.time_grant_ms) < 0;
    s.time_grant_ms = 0;                                   /* one use */
    if (granted) {
      /* Only the time the owner confirmed (advanced by the time since it was asked), never
       * another value sent inside the grant window. */
      int64_t want = (int64_t)s.time_req_unix + (int64_t)((tick - s.time_req_tick) / 1000u);
      int64_t off = (int64_t)unix_s - want;
      if (off >= -TIME_GRANT_SLACK_S && off <= TIME_GRANT_SLACK_S) return true;
      *status = LINK_ERR_DENIED;
      return false;
    }
  }
  if (vault_state() == VAULT_NONE || !rtc_clock_get_unix(&now, &ms)) return true;   /* first setup */
  int64_t d = (int64_t)unix_s - (int64_t)now;
  uint32_t ad = (uint32_t)(d < 0 ? -d : d);
  /* Small corrections are free, but only TIME_FREE_DELTA_S in total since boot or the
   * last owner-confirmed change (locking does not reset it) */
  if (ad <= (uint32_t)TIME_FREE_DELTA_S && s.time_free_used + ad <= (uint32_t)TIME_FREE_DELTA_S) {
    s.time_free_used += ad;
    return true;
  }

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
  uint8_t req[4] = { (uint8_t)unix_s, (uint8_t)(unix_s >> 8), (uint8_t)(unix_s >> 16), (uint8_t)(unix_s >> 24) };
  *status = start(OP_TIME, req, sizeof(req), "SET CLOCK?", lines);   /* kept only if shown */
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
    ui_link_notice_backup();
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
  s.merge = inf.merge != 0u;
  if (s.merge) {
    snprintf(l3, sizeof(l3), "keeps all %u here", backup_entry_count());
  } else {
    snprintf(l3, sizeof(l3), "replaces all %u here", backup_entry_count());
  }
  const char *lines[5] = { l1, l2, l3, s.merge ? "adds what is new" : backup_device_has_key() ? "device keys deleted" : "",
                           stored ? "" : "then: enter words" };     /* a restore deletes the smart-card key */
  st = start(OP_RESTORE, NULL, 0, s.merge ? "MERGE BACKUP?" : "RESTORE ALL?", lines);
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
    snprintf(m, sizeof(m), s.merge ? "%u added" : "%u entries", count);
    ui_link_notice(s.merge ? "backup merged" : "backup restored", m);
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
    if (n + 5u + tl > (s.out_max ? s.out_max : LINK_MAX_PAYLOAD)) break;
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
 * fields [tag u8][len u8][value]: title, user, url, TOTP digits/period/algo, expires, pinned, changed.
 * Fields that do not fit are left out (flag LINK_EF_TRUNCATED). */
static uint8_t cmd_get(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  static const uint8_t pub[] = { FIELD_TITLE, FIELD_USER, FIELD_URL, FIELD_EXPIRES, FIELD_PINNED, FIELD_CHANGED,
                                 FIELD_TOTP_DIGITS, FIELD_TOTP_PERIOD,
                                 FIELD_TOTP_ALGO, FIELD_ID_PROFILE, FIELD_ID_GIVEN, FIELD_ID_FAMILY, FIELD_ID_FULL,
                                 FIELD_ID_STREET, FIELD_ID_CITY, FIELD_ID_POSTAL, FIELD_ID_COUNTRY, FIELD_ID_PHONE,
                                 FIELD_ID_EMAIL, FIELD_CARD_HOLDER };
                                 /* never FIELD_ID_BIRTH / FIELD_ID_NUMBER / FIELD_CARD_NUMBER / FIELD_CARD_EXPIRY
                                  * (the card expiry is only typed) */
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
    if (pub[i] < 32u && !(tags & (1uL << pub[i]))) continue;
    if (pub[i] >= 32u && pub[i] < FIELD_CARD_HOLDER && type != ENTRY_IDENTITY) continue;
    if (pub[i] >= FIELD_CARD_HOLDER && type != ENTRY_CARD) continue;
    uint16_t l = 0;
    uint8_t *v = &out[n + 2];
    uint16_t lim = s.out_max ? s.out_max : LINK_MAX_PAYLOAD;
    uint16_t room = (uint16_t)(n + 2u < lim ? lim - n - 2u : 0u);
    if (n + 2u > lim || entry_field(id, (entry_field_t)pub[i], v, room > 255u ? 255u : room, &l) != VLOG_OK) {
      flags |= LINK_EF_TRUNCATED;
      continue;
    }
    if (l == 0u) continue;                                 /* identity field not set */
    out[n] = pub[i];
    out[n + 1] = (uint8_t)l;
    n = (uint16_t)(n + 2u + l);
  }
  if (type == ENTRY_CARD) {                         /* card: the last 4 digits only, computed here */
    char num[20];
    uint16_t l = 0;
    uint16_t lim = s.out_max ? s.out_max : LINK_MAX_PAYLOAD;
    if (entry_field(id, FIELD_CARD_NUMBER, num, sizeof(num), &l) == VLOG_OK && l >= 4u && n + 6u <= lim) {
      out[n] = FIELD_CARD_LAST4;
      out[n + 1] = 4u;
      memcpy(&out[n + 2], &num[l - 4u], 4);
      n = (uint16_t)(n + 6u);
    }
    crypto_wipe(num, sizeof(num));
  }
  put16(out, id);
  out[2] = type;
  out[3] = flags;
  *olen = n;
  return LINK_OK;
}

/* ------------------------------------------------------------------ */
/* SETTINGS_GET / SETTINGS_SET (v4, for the host app)                   */

/* Response: version 1, mode u8 (0 strict, 1 geek), autolock_s u16, sleep_s u16, tz_min i16,
 * full_refresh u8 (0 rare, 1 normal, 2 off), leds u8, idle_s u16, usb_lock u8, host_info u8,
 * list_order u8 (0 added, 1 A-Z), theme u8 (0 light, 1 dark), host_text u8 (v9: computer text, device-only);
 * older firmware ends earlier.
 * Readable without a session: nothing secret. */
static uint8_t cmd_settings_get(uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len) return LINK_ERR_LENGTH;
  out[0] = 1u;
  out[1] = ui_geek() ? 1u : 0u;
  put16(&out[2], ui_autolock());
  put16(&out[4], ui_sleep_timeout());
  put16(&out[6], (uint16_t)ui_tz());
  out[8] = ui_full_refresh();
  out[9] = ui_leds() ? 1u : 0u;
  put16(&out[10], ui_idle_timeout());
  out[12] = ui_usb_lock() ? 1u : 0u;
  out[13] = ui_host_info() ? 1u : 0u;
  out[14] = ui_sort_az() ? 1u : 0u;
  out[15] = ui_dark() ? 1u : 0u;
  out[16] = ui_host_text() ? 1u : 0u;
  *olen = 17;
  return LINK_OK;
}

static bool in_table(uint16_t v, const uint16_t *t, uint8_t n, bool allow_zero)
{
  for (uint8_t i = 0; i < n; i++) if (t[i] == v && (v != 0u || allow_zero)) return true;
  return false;
}

static void setting_str(uint8_t field, uint16_t v, char *out, size_t max)
{
  switch (field) {
    case SET_MODE:     snprintf(out, max, "%s", v ? "geek" : "strict"); break;
    case SET_AUTOLOCK:
    case SET_IDLE:
    case SET_SLEEP:    settings_seconds_str(v, out, (unsigned)max); break;
    case SET_TZ:       settings_tz_str((int16_t)v, out, (unsigned)max); break;
    case SET_FULL:     snprintf(out, max, "%s", settings_full_str((uint8_t)v)); break;
    case SET_LIST_ORDER: snprintf(out, max, "%s", v ? "A-Z" : "added"); break;
    case SET_THEME:    snprintf(out, max, "%s", v ? "dark" : "light"); break;
    default:           snprintf(out, max, "%s", v ? "on" : "off"); break;
  }
}

/* Request: field u8, value (u8 for mode / full / leds, u16 for autolock / sleep, i16 for tz).
 * Never PIN, wipe or autolock off: those stay on the device. */
static uint8_t cmd_settings_set(const uint8_t *p, uint16_t len)
{
  if (len < 2u) return LINK_ERR_LENGTH;
  uint8_t field = p[0];
  bool wide = field == SET_AUTOLOCK || field == SET_SLEEP || field == SET_TZ || field == SET_IDLE;
  if (len != (wide ? 3u : 2u)) return LINK_ERR_LENGTH;
  uint16_t v = wide ? get16(&p[1]) : p[1];
  uint16_t old = 0;
  const char *name = "";
  switch (field) {
    case SET_MODE:     if (v > 1u) return LINK_ERR_VALUE; old = ui_geek(); name = "mode"; break;
    case SET_AUTOLOCK: if (!in_table(v, settings_autolock_s, SETTINGS_AUTOLOCK_COUNT, false)) return LINK_ERR_VALUE;
                       old = ui_autolock(); name = "autolock"; break;
    case SET_SLEEP:    if (!in_table(v, settings_sleep_s, SETTINGS_SLEEP_COUNT, true)) return LINK_ERR_VALUE;
                       old = ui_sleep_timeout(); name = "sleep"; break;
    case SET_TZ: {
      int16_t tz = (int16_t)v;
      if (tz < SETTINGS_TZ_MIN || tz > SETTINGS_TZ_MAX || tz % SETTINGS_TZ_STEP_MIN != 0) return LINK_ERR_VALUE;
      old = (uint16_t)ui_tz(); name = "time zone"; break;
    }
    case SET_FULL:     if (v >= SETTINGS_FULL_COUNT) return LINK_ERR_VALUE; old = ui_full_refresh(); name = "full refresh"; break;
    case SET_LEDS:     if (v > 1u) return LINK_ERR_VALUE; old = ui_leds(); name = "leds"; break;
    case SET_IDLE:     if (!in_table(v, settings_idle_s, SETTINGS_IDLE_COUNT, true)) return LINK_ERR_VALUE;
                       old = ui_idle_timeout(); name = "idle screen"; break;
    /* The computer may only switch the USB-loss lock ON; off is device-only (like autolock off) */
    case SET_USB_LOCK: if (v != 1u) return LINK_ERR_VALUE; old = ui_usb_lock(); name = "usb lock"; break;
    case SET_HOST_INFO: if (v > 1u) return LINK_ERR_VALUE; old = ui_host_info(); name = "host info"; break;
    case SET_LIST_ORDER: if (v > 1u) return LINK_ERR_VALUE; old = ui_sort_az(); name = "list order"; break;
    case SET_THEME:    if (v > 1u) return LINK_ERR_VALUE; old = ui_dark(); name = "theme"; break;
    default:           return LINK_ERR_VALUE;
  }
  char a[16], b[16], l2[24];
  setting_str(field, old, a, sizeof(a));
  setting_str(field, v, b, sizeof(b));
  snprintf(l2, sizeof(l2), "%.9s -> %.9s", a, b);
  const char *lines[5] = { name, l2, "", "a computer asks to", "change it." };
  return start(OP_SETTING, p, len, "CHANGE SETTING?", lines);
}

static void exec_setting(void)
{
  uint8_t field = s.req[0];
  uint16_t v = (field == SET_AUTOLOCK || field == SET_SLEEP || field == SET_TZ || field == SET_IDLE)
               ? get16(&s.req[1]) : s.req[1];
  switch (field) {
    case SET_MODE:     ui_set_geek(v != 0u); break;
    case SET_AUTOLOCK: ui_set_autolock(v); break;
    case SET_SLEEP:    ui_set_sleep(v); break;
    case SET_TZ:       (void)ui_set_tz((int16_t)v); break;
    case SET_FULL:     (void)ui_set_full_refresh((uint8_t)v); break;
    case SET_IDLE:     ui_set_idle(v); break;
    case SET_USB_LOCK: ui_set_usb_lock(true); break;
    case SET_HOST_INFO: ui_set_host_info(v != 0u); break;
    case SET_LIST_ORDER: ui_set_sort_az(v != 0u); break;
    case SET_THEME:    ui_set_dark(v != 0u); break;
    default:           ui_set_leds(v != 0u); break;
  }
  kconfirm_cancel();                                  /* a grant a stricter value did not need */
  finish(LINK_OK, 0);
  ui_link_done("setting changed", "", false);
}

/* ------------------------------------------------------------------ */

#if INKVAULT_AUDIT
/* AUDIT_READ. Request: after u32 (0 = from the oldest kept). Response: last u32 (newest number),
 * then [len u8][record] for the records after `after`, oldest first, as many as fit; none = up to date.
 * Records hold domains, entry titles, field types and results, never a secret (audit.h). */
static uint8_t cmd_audit_read(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len != 4u) return LINK_ERR_LENGTH;
  uint32_t after = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
  uint32_t last = audit_last();
  uint16_t max = s.out_max ? s.out_max : LINK_MAX_PAYLOAD;
  for (int i = 0; i < 4; i++) out[i] = (uint8_t)(last >> (8 * i));
  uint16_t n = 4;
  uint32_t first = last > AUDIT_SLOTS ? last - AUDIT_SLOTS + 1u : 1u;
  for (uint32_t no = after + 1u > first ? after + 1u : first; no <= last && last != 0u; no++) {
    uint8_t b[AUDIT_REC_MAX];
    size_t l = audit_raw(no, b, sizeof(b));
    if (l == 0u) continue;
    if (n + 1u + l > max) break;
    out[n] = (uint8_t)l;
    memcpy(&out[n + 1u], b, l);
    n = (uint16_t)(n + 1u + l);
  }
  *olen = n;
  return LINK_OK;
}
#endif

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
    case LINK_CMD_SETTINGS_GET:
      return cmd_settings_get(len, out, olen);
    case LINK_CMD_SETTINGS_SET:
      if (vault_state() == VAULT_NONE) return LINK_ERR_LOCKED;
      if (s.state == ST_WAITING) return LINK_ERR_BUSY;
      return cmd_settings_set(p, len);
    case LINK_CMD_CANCEL:
      if (s.state == ST_WAITING) {
        finish(LINK_ERR_DENIED, 0);
        s.state = ST_IDLE;
        ui_link_done(NULL, NULL, false);
      }
      backup_abort();
      import_end("cancelled");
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
    case LINK_CMD_PUT:    return cmd_put(p, len, out, olen);
    case LINK_CMD_IMPORT: return cmd_import(p, len);
    case LINK_CMD_APPEND: return cmd_append(p, len);
    case LINK_CMD_DELETE: return cmd_delete(p, len);
    case LINK_CMD_BOOT_UPDATE: return cmd_boot_update(p, len, out, olen);
    case LINK_CMD_BACKUP: return cmd_backup(len);
    case LINK_CMD_BACKUP_READ: return cmd_backup_read(p, len, out, olen);
    case LINK_CMD_RESTORE: return cmd_restore(p, len);
    case LINK_CMD_RESTORE_WRITE: return cmd_restore_write(p, len, out, olen);
#if INKVAULT_AUDIT
    case LINK_CMD_AUDIT_READ: return cmd_audit_read(p, len, out, olen);
#endif
    default:              return LINK_ERR_UNKNOWN;
  }
}

void link_vault_poll(void)
{
  static bool was_unlocked;
  if (!unlocked()) {
    s.session = false;
    s.fresh = 0u;
    if (was_unlocked) backup_abort();                      /* the vault locked: forget transfers */
    was_unlocked = false;
    import_end("locked");
  } else {
    was_unlocked = true;
  }
  if (s.imp.on && !usb_cdc_connected(USB_CDC_LINK)) import_end("port closed");
  if (s.imp.on && (HAL_GetTick() - s.imp.last_ms) > IMPORT_IDLE_MS) import_end("timed out");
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
  if (a < 0 || (s.op != OP_TIME && s.op != OP_DFU && s.op != OP_SETTING && !unlocked())) {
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
    case OP_SETTING:
      exec_setting();
      break;
    case OP_BOOT:
      exec_boot();
      break;
    case OP_IMPORT:
      s.imp.on = true;
      s.imp.total = s.imp.left = get16(s.req);
      s.imp.added = 0;
      s.imp.last_ms = HAL_GetTick();
      finish(LINK_OK, 0);
      ui_link_done("import allowed", "new entries only", true);
      break;
    case OP_PAIR:
      s.pair_go = true;
      finish(LINK_OK, 0);
      ui_link_done("computer paired", "link encrypted", false);
      break;
    case OP_DFU:
      s.dfu_go = true;
      finish(LINK_OK, 0);
      ui_link_done("update mode", "rebooting...", false);
      break;
    case OP_TIME:
      s.time_free_used = 0;              /* the free budget restarts only after an owner-confirmed change */
      s.time_req_unix = (uint32_t)s.req[0] | (uint32_t)s.req[1] << 8 | (uint32_t)s.req[2] << 16 |
                        (uint32_t)s.req[3] << 24;
      s.time_req_tick = s.t0;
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

bool link_vault_waiting(void)
{
  return s.state == ST_WAITING;
}

uint8_t link_vault_dfu_ask(void)
{
  static const char *const lines[5] = { "reboot into the", "USB update mode?", "only if YOU are", "flashing firmware.",
                                        "not you? DENY." };
  return start(OP_DFU, NULL, 0, "UPDATE FIRMWARE?", lines);
}

bool link_vault_take_dfu(void)
{
  bool go = s.dfu_go;
  s.dfu_go = false;
  return go;
}

void link_vault_pair_cancel(void)
{
  s.pair_go = false;
  if (s.state == ST_WAITING && s.op == OP_PAIR) {
    finish(LINK_ERR_DENIED, 0);
    ui_link_done("pairing", "cancelled", false);
  }
}

uint8_t link_vault_pair_ask(const char *sas)
{
  s.pair_go = false;                                     /* never an approval from an earlier screen */
  if (s.state == ST_WAITING) return LINK_ERR_BUSY;
  if (!ui_link_pair(sas)) return LINK_ERR_BUSY;          /* "pair" screen: the SAS in big digits */
  kconfirm_arm(KC_OP_PAIR, 0u);
  s.op = OP_PAIR;
  s.req_len = 0;
  s.t0 = HAL_GetTick();
  s.state = ST_WAITING;
  return LINK_PENDING;
}

bool link_vault_take_pair(void)
{
  bool go = s.pair_go;
  s.pair_go = false;
  return go;
}

void link_vault_set_out_max(uint16_t max)
{
  s.out_max = max;
}
